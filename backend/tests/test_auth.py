from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
from secrets import token_urlsafe
from uuid import UUID, uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import jwt
import pytest
from sqlalchemy.orm import Session

from app.auth import Registration, create_account
from app.database import database_url, engine_for
from app.main import app
from app.models import AuthSession, RoleName, User


@pytest.fixture(scope="module")
def auth_environment():
    url = os.environ.get("FORENSICS_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set FORENSICS_TEST_DATABASE_URL to run PostgreSQL integration tests.")
    with pytest.MonkeyPatch.context() as changes:
        changes.setenv("FORENSICS_DATABASE_URL", url)
        changes.setenv("FORENSICS_JWT_SECRET", token_urlsafe(48))
        changes.setenv("FORENSICS_AUDIT_SECRET", os.environ.get(
            "FORENSICS_AUDIT_SECRET", "forensic-test-only-audit-secret-v1-000000",
        ))
        if not (database_url().database or "").startswith("forensic_test_"):
            pytest.fail("The integration database name must start with forensic_test_.")
        command.upgrade(Config(str(Path(__file__).resolve().parents[1] / "alembic.ini")), "head")
        yield


@pytest.fixture
def client(auth_environment):
    with TestClient(app) as test_client:
        yield test_client


def new_registration() -> dict:
    return {
        "email": f"investigator-{uuid4().hex}@example.com",
        "display_name": "Test Investigator",
        "password": token_urlsafe(24),
    }


def register_investigator(client, registration):
    response = client.post("/api/auth/register", json=registration)
    assert response.status_code == 201, response.text
    return response.json()


def login(client, registration):
    response = client.post("/api/auth/login", json={
        "email": registration["email"],
        "password": registration["password"],
    })
    assert response.status_code == 200, response.text
    assert response.json()["expires_in"] == 900
    assert response.headers["cache-control"] == "no-store"
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def administrator_login(client):
    administrator = new_registration()
    with Session(engine_for(database_url()), expire_on_commit=False) as session:
        create_account(session, Registration(**administrator), RoleName.ADMINISTRATOR)
    return login(client, administrator)


def test_registration_normalizes_email_and_hashes_password(client):
    registration = new_registration()
    registration["email"] = registration["email"].upper()
    account = register_investigator(client, registration)
    assert account["email"] == registration["email"].lower()
    assert account["roles"] == ["investigator"]
    assert "password" not in account and "password_hash" not in account

    with Session(engine_for(database_url())) as session:
        stored = session.get_one(User, UUID(account["id"]))
        assert stored.password_hash.startswith("$argon2id$")
        assert registration["password"] not in stored.password_hash

    registration["email"] = registration["email"].lower()
    assert client.post("/api/auth/register", json=registration).status_code == 409


def test_registration_cannot_assign_roles_and_validation_hides_password(client):
    registration = new_registration()
    promoted = {**registration, "role": "administrator"}
    assert client.post("/api/auth/register", json=promoted).status_code == 422
    registration["password"] = "short-test"
    response = client.post("/api/auth/register", json=registration)
    assert response.status_code == 422
    assert registration["password"] not in response.text


def test_access_depends_on_the_database_role(client):
    investigator = new_registration()
    register_investigator(client, investigator)
    investigator_headers = login(client, investigator)
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/me", headers=investigator_headers).json()["roles"] == ["investigator"]
    assert client.get("/api/admin/users", headers=investigator_headers).status_code == 403

    administrator_headers = administrator_login(client)
    assert client.get("/api/auth/me", headers=administrator_headers).json()["roles"] == ["administrator"]
    response = client.get("/api/admin/users?limit=1", headers=administrator_headers)
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert "password_hash" not in response.json()[0]


def test_logout_revokes_only_the_current_session(client):
    registration = new_registration()
    register_investigator(client, registration)
    first = login(client, registration)
    second = login(client, registration)
    result = client.post("/api/auth/logout", headers=first)
    assert result.status_code == 204 and not result.content
    assert client.get("/api/auth/me", headers=first).status_code == 401
    assert client.get("/api/auth/me", headers=second).status_code == 200


def test_disabled_account_cannot_log_in_or_use_existing_session(client):
    registration = new_registration()
    account = register_investigator(client, registration)
    headers = login(client, registration)
    administrator_headers = administrator_login(client)
    status_url = f"/api/admin/users/{account['id']}/status"
    assert client.patch(status_url, json={"is_active": False}, headers=headers).status_code == 403
    state = client.patch(status_url, json={"is_active": False}, headers=administrator_headers)
    assert state.status_code == 200 and state.json()["is_active"] is False
    assert client.get("/api/auth/me", headers=headers).status_code == 401
    assert client.post("/api/auth/login", json={
        "email": registration["email"], "password": registration["password"],
    }).status_code == 401
    state = client.patch(status_url, json={"is_active": True}, headers=administrator_headers)
    assert state.status_code == 200 and state.json()["is_active"] is True
    assert client.get("/api/auth/me", headers=headers).status_code == 401
    login(client, registration)


def test_expired_session_is_rejected(client):
    registration = new_registration()
    register_investigator(client, registration)
    headers = login(client, registration)
    encoded = headers["Authorization"].removeprefix("Bearer ")
    session_id = jwt.decode(
        encoded, os.environ["FORENSICS_JWT_SECRET"], algorithms=["HS256"],
        audience="forensic-workbench-api", issuer="forensic-workbench",
    )["jti"]
    with Session(engine_for(database_url())) as session:
        session.get_one(AuthSession, UUID(session_id)).expires_at = datetime.now(UTC) - timedelta(seconds=1)
        session.commit()
    assert client.get("/api/auth/me", headers=headers).status_code == 401


def test_bad_credentials_and_invalid_bearer_are_rejected(client):
    registration = new_registration()
    register_investigator(client, registration)
    unknown = new_registration()
    for credentials in (
        {"email": registration["email"], "password": unknown["password"]},
        {"email": unknown["email"], "password": registration["password"]},
    ):
        response = client.post("/api/auth/login", json=credentials)
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid email or password."}
    response = client.get("/api/auth/me", headers={"Authorization": "Bearer invalid"})
    assert response.status_code == 401
