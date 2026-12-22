from datetime import datetime
from enum import StrEnum
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger, Boolean, CheckConstraint, Column, DateTime, ForeignKey, Identity, Index, LargeBinary, String,
    Table, Text, UniqueConstraint, Uuid, func, true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class RoleName(StrEnum):
    INVESTIGATOR = "investigator"
    ADMINISTRATOR = "administrator"


user_roles = Table(
    "user_roles",
    Base.metadata,
    Column("user_id", Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("role_id", String(32), ForeignKey("roles.name"), primary_key=True),
)


class Role(Base):
    __tablename__ = "roles"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("email", name="uq_users_email"),
        CheckConstraint("email = lower(email)", name="ck_users_email_lowercase"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    email: Mapped[str] = mapped_column(String(254))
    display_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, server_default=true())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    roles: Mapped[list[Role]] = relationship(secondary=user_roles, lazy="selectin")


class AuthSession(Base):
    __tablename__ = "auth_sessions"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CaseStatus(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (
        UniqueConstraint("number", name="uq_investigations_number"),
        CheckConstraint("status IN ('open', 'in_progress', 'closed')", name="ck_investigations_status"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    number: Mapped[int] = mapped_column(BigInteger, Identity())
    title: Mapped[str] = mapped_column(String(160))
    description: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), server_default=CaseStatus.OPEN.value)
    created_by: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(),
    )
    version: Mapped[int] = mapped_column(default=1, server_default="1")

    __mapper_args__ = {"version_id_col": version}

    @property
    def reference(self) -> str:
        return f"INV-{self.number:06d}"


class InvestigationMember(Base):
    __tablename__ = "investigation_members"

    investigation_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True,
    )
    user_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True,
    )
    access_version: Mapped[int] = mapped_column(default=0, server_default="0")


class InvestigationEvent(Base):
    __tablename__ = "investigation_events"
    __table_args__ = (
        Index("ix_investigation_events_case_created", "investigation_id", "created_at"),
        CheckConstraint("kind IN ('created', 'updated', 'evidence_uploaded')", name="ck_investigation_events_kind"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("investigations.id", ondelete="CASCADE"))
    actor_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id"))
    kind: Mapped[str] = mapped_column(String(24))
    changed_fields: Mapped[list[str]] = mapped_column(JSONB)
    previous_status: Mapped[str | None] = mapped_column(String(16))
    new_status: Mapped[str | None] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EvidenceUpload(Base):
    __tablename__ = "evidence_uploads"
    __table_args__ = (
        UniqueConstraint("investigation_id", "artifact_type", "sha256", name="uq_evidence_upload_case_artifact_digest"),
        Index("ix_evidence_upload_case_created", "investigation_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("investigations.id", ondelete="CASCADE"))
    uploader_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id"))
    filename: Mapped[str] = mapped_column(String(255))
    artifact_type: Mapped[str] = mapped_column(String(24))
    format: Mapped[str] = mapped_column(String(8))
    sha256: Mapped[str] = mapped_column(String(64))
    byte_size: Mapped[int]
    record_count: Mapped[int]
    warning_count: Mapped[int]
    original_access_enabled: Mapped[bool] = mapped_column(Boolean, server_default="false")
    owner_access_enabled: Mapped[bool] = mapped_column(Boolean, server_default=true())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EvidenceAssignment(Base):
    __tablename__ = "evidence_assignments"

    upload_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("evidence_uploads.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True)


class EvidencePayload(Base):
    __tablename__ = "evidence_payloads"
    __table_args__ = (
        CheckConstraint(
            "wrapping_key_id = 'legacy' OR wrapping_key_id ~ '^key-[0-9a-f]{32}$'",
            name="ck_evidence_payload_wrapping_key_id",
        ),
    )

    upload_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("evidence_uploads.id", ondelete="CASCADE"), primary_key=True)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    wrapping_key_id: Mapped[str] = mapped_column(String(36), server_default="legacy")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"
    __table_args__ = (UniqueConstraint("upload_id", "position", name="uq_evidence_record_upload_position"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    upload_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("evidence_uploads.id", ondelete="CASCADE"))
    position: Mapped[int]
    source_reference: Mapped[str] = mapped_column(String(40))
    attributes: Mapped[dict[str, str | int]] = mapped_column(JSONB)
    warnings: Mapped[list[str]] = mapped_column(JSONB)


class EvidenceVerification(Base):
    __tablename__ = "evidence_verifications"
    __table_args__ = (
        Index("ix_evidence_verifications_upload_checked", "upload_id", "checked_at"),
        CheckConstraint(
            "(status = 'verified' AND reason = 'match') OR "
            "(status = 'failed' AND reason IN ('authentication_failed', 'digest_mismatch')) OR "
            "(status = 'unavailable' AND reason IN ('payload_missing', 'key_unavailable', 'key_unwrap_failed'))",
            name="ck_evidence_verification_outcome",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    upload_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("evidence_uploads.id", ondelete="CASCADE"))
    checked_by: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id"))
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(32))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class EvidenceAccessEvent(Base):
    __tablename__ = "evidence_access_events"
    __table_args__ = (Index("ix_evidence_access_target_created", "case_id", "upload_id", "created_at"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(Uuid)
    upload_id: Mapped[UUID] = mapped_column(Uuid)
    actor_id: Mapped[UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(24))
    outcome: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.clock_timestamp())


class AuditHead(Base):
    __tablename__ = "audit_heads"

    scope: Mapped[str] = mapped_column(String(36), primary_key=True)
    last_sequence: Mapped[int] = mapped_column(BigInteger)
    last_hash: Mapped[str] = mapped_column(String(64))
    seal: Mapped[str] = mapped_column(String(64))


class AuditEvent(Base):
    __tablename__ = "audit_events"

    scope: Mapped[str] = mapped_column(String(36), primary_key=True)
    sequence: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    actor_id: Mapped[UUID | None] = mapped_column(Uuid)
    case_id: Mapped[UUID | None] = mapped_column(Uuid)
    evidence_id: Mapped[UUID | None] = mapped_column(Uuid)
    action: Mapped[str] = mapped_column(String(40))
    outcome: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    previous_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))


class InvestigationReport(Base):
    __tablename__ = "investigation_reports"
    __table_args__ = (Index("ix_reports_case_actor_created", "investigation_id", "actor_id", "created_at"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    investigation_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("investigations.id", ondelete="CASCADE"))
    actor_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    snapshot: Mapped[dict] = mapped_column(JSONB)
    access_version: Mapped[int] = mapped_column(default=0, server_default="0")


class InvestigationQuery(Base):
    __tablename__ = "investigation_queries"
    __table_args__ = (
        Index("ix_investigation_queries_case_actor_created", "investigation_id", "actor_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    investigation_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("investigations.id", ondelete="CASCADE"))
    actor_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"))
    criteria: Mapped[dict] = mapped_column(JSONB)
    direct_count: Mapped[int]
    connected_count: Mapped[int]
    disclosure: Mapped[dict | None] = mapped_column(JSONB)
    access_version: Mapped[int] = mapped_column(default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
