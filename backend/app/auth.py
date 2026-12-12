from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import os
from secrets import token_urlsafe
from typing import Annotated
from uuid import UUID, uuid4

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from jwt import InvalidTokenError
from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .audit_chain import audit_event
from .database import DatabaseSession
from .models import AuthSession, Role, RoleName, User, user_roles


TOKEN_ISSUER = "forensic-workbench"
TOKEN_AUDIENCE = "forensic-workbench-api"
ACCESS_TOKEN_SECONDS = 900
password_hasher = PasswordHasher()
dummy_hash = password_hasher.hash(token_urlsafe(32))
bearer_scheme = HTTPBearer(auto_error=False)
auth_router = APIRouter(prefix="/api/auth", tags=["Authentication"])
admin_router = APIRouter(prefix="/api/admin", tags=["Administration"])


class Registration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    display_name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    password: str = Field(min_length=12, max_length=128)


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: UUID
    email: EmailStr
    display_name: str
    is_active: bool
    roles: list[RoleName]


class AccountStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_active: bool = Field(strict=True)


class AccessToken(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = ACCESS_TOKEN_SECONDS


@dataclass(frozen=True)
class Principal:
    user: User
    login_session: AuthSession


class EmailAlreadyRegistered(Exception):
    pass


def signing_key() -> str:
    key = os.environ.get("FORENSICS_JWT_SECRET", "")
    if len(key.encode()) < 32:
        raise HTTPException(503, "Token signing is not configured.")
    return key


def unauthorized(detail: str = "Valid authentication is required.") -> HTTPException:
    return HTTPException(401, detail, headers={"WWW-Authenticate": "Bearer"})


def user_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id, email=user.email, display_name=user.display_name, is_active=user.is_active,
        roles=sorted(role.name for role in user.roles),
    )


def create_account(session: Session, registration: Registration, role_name: RoleName) -> User:
    if session.get(Role, role_name) is None:
        raise RuntimeError("Required roles are missing. Run the database migrations.")
    account_id = session.scalar(
        insert(User)
        .values(
            email=registration.email.lower(),
            display_name=registration.display_name,
            password_hash=password_hasher.hash(registration.password),
        )
        .on_conflict_do_nothing(constraint="uq_users_email")
        .returning(User.id)
    )
    if account_id is None:
        raise EmailAlreadyRegistered
    session.execute(user_roles.insert().values(user_id=account_id, role_id=role_name))
    audit_event(session, "account.register", "allowed", role_name.value, actor_id=account_id)
    session.commit()
    return session.get_one(User, account_id)


def authenticated_principal(
    session: DatabaseSession,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> Principal:
    if credentials is None:
        raise unauthorized()

    key = signing_key()
    try:
        claims = jwt.decode(
            credentials.credentials, key, algorithms=["HS256"], issuer=TOKEN_ISSUER,
            audience=TOKEN_AUDIENCE,
            options={"require": ["sub", "jti", "iat", "exp", "iss", "aud"]},
        )
        user_id = UUID(claims["sub"])
        login_session_id = UUID(claims["jti"])
    except (InvalidTokenError, ValueError, TypeError, AttributeError):
        raise unauthorized() from None

    valid_login = session.execute(
        select(User, AuthSession)
        .join(AuthSession, AuthSession.user_id == User.id)
        .where(
            User.id == user_id, User.is_active.is_(True), AuthSession.id == login_session_id,
            AuthSession.revoked_at.is_(None), AuthSession.expires_at > datetime.now(UTC),
        )
    ).one_or_none()
    if valid_login is None:
        raise unauthorized()
    user, login_session = valid_login
    return Principal(user=user, login_session=login_session)


Authenticated = Annotated[Principal, Depends(authenticated_principal)]


def require_administrator(principal: Authenticated) -> Principal:
    if not any(role.name == RoleName.ADMINISTRATOR for role in principal.user.roles):
        raise HTTPException(403, "Administrator access is required.")
    return principal


Administrator = Annotated[Principal, Depends(require_administrator)]


@auth_router.post("/register", response_model=UserResponse, status_code=201)
def register(registration: Registration, session: DatabaseSession) -> UserResponse:
    try:
        user = create_account(session, registration, RoleName.INVESTIGATOR)
    except EmailAlreadyRegistered:
        raise HTTPException(409, "An account with this email already exists.") from None
    return user_response(user)


@auth_router.post("/login", response_model=AccessToken)
def login(credentials: Login, response: Response, session: DatabaseSession) -> AccessToken:
    key = signing_key()
    user = session.scalar(select(User).where(User.email == credentials.email.lower()))
    target_hash = user.password_hash if user is not None else dummy_hash
    try:
        password_hasher.verify(target_hash, credentials.password)
    except (VerificationError, InvalidHashError):
        audit_event(session, "auth.login", "denied", "invalid_credentials")
        session.commit()
        raise unauthorized("Invalid email or password.") from None
    if user is None or not user.is_active:
        audit_event(session, "auth.login", "denied", "invalid_credentials")
        session.commit()
        raise unauthorized("Invalid email or password.")

    session.refresh(user, with_for_update=True)
    if not user.is_active or user.password_hash != target_hash:
        audit_event(session, "auth.login", "denied", "invalid_credentials")
        session.commit()
        raise unauthorized("Invalid email or password.")

    if password_hasher.check_needs_rehash(user.password_hash):
        user.password_hash = password_hasher.hash(credentials.password)

    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=ACCESS_TOKEN_SECONDS)
    login_session = AuthSession(id=uuid4(), user_id=user.id, expires_at=expires_at)
    token = jwt.encode(
        {
            "sub": str(user.id), "jti": str(login_session.id), "iat": now, "exp": expires_at,
            "iss": TOKEN_ISSUER, "aud": TOKEN_AUDIENCE,
        },
        key,
        algorithm="HS256",
    )
    session.add(login_session)
    audit_event(session, "auth.login", "allowed", "session_started", actor_id=user.id)
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return AccessToken(access_token=token)


@auth_router.get("/me", response_model=UserResponse)
def current_account(principal: Authenticated, response: Response) -> UserResponse:
    response.headers["Cache-Control"] = "no-store"
    return user_response(principal.user)


@auth_router.post("/logout", status_code=204)
def logout(principal: Authenticated, session: DatabaseSession) -> None:
    principal.login_session.revoked_at = datetime.now(UTC)
    audit_event(session, "auth.logout", "allowed", "session_revoked", actor_id=principal.user.id)
    session.commit()


@admin_router.get("/users", response_model=list[UserResponse])
def list_accounts(
    administrator: Administrator,
    session: DatabaseSession,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[UserResponse]:
    accounts = session.scalars(select(User).order_by(User.email).offset(offset).limit(limit))
    response.headers["Cache-Control"] = "no-store"
    return [user_response(account) for account in accounts]


@admin_router.patch("/users/{user_id}/status", response_model=UserResponse)
def update_account_status(
    user_id: UUID,
    status: AccountStatus,
    administrator: Administrator,
    session: DatabaseSession,
    response: Response,
) -> UserResponse:
    account = session.get(User, user_id, with_for_update=True)
    if account is None:
        raise HTTPException(404, "Account not found.")
    if any(role.name == RoleName.ADMINISTRATOR for role in account.roles):
        raise HTTPException(403, "Administrator accounts cannot be changed through this endpoint.")

    account.is_active = status.is_active
    if not status.is_active:
        session.execute(
            update(AuthSession)
            .where(AuthSession.user_id == account.id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
    audit_event(session, "account.status", "allowed", "activated" if status.is_active else "deactivated",
                actor_id=administrator.user.id)
    session.commit()
    response.headers["Cache-Control"] = "no-store"
    return user_response(account)
