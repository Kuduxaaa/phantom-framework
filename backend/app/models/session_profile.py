"""
Session profiles of a workspace (`docs/guides/session-profiles.md`): the test
identities the user provides (headers and a scoped cookie jar), applied
to Repeater sends and health checks. The values are encrypted with the
configuration key and never leave the backend in plain text.
"""

from sqlalchemy import JSON, Column, DateTime, Integer, String, Text, UniqueConstraint, func

from app.database import Base


class SessionProfile(Base):
    """
    One test identity.

    Attributes:
        secrets: Fernet token of `{"headers": [[name, value]], "cookies":
            [{name, value, domain, path, host_only}]}`.
        check: The health check request `{method, url, expect_status,
            expect_text}`, or None.
        health: unknown | healthy | expired | failing.
        login: The login recipe `{steps, apply, refresh_minutes}` with
            credentials only as `{{name}}` references (their values are in
            `secrets` under `vars`), or None.
        login_ran_at: When the recipe last signed the identity in.
    """

    __tablename__ = 'session_profiles'

    id = Column(Integer, primary_key=True)
    name = Column(String(80), nullable=False)
    role = Column(String(64), nullable=True)
    description = Column(String(500), nullable=True)
    secrets = Column(Text, nullable=False)
    check = Column(JSON, nullable=True)
    health = Column(String(16), nullable=False, default='unknown', server_default='unknown')
    health_note = Column(String(500), nullable=True)
    health_checked_at = Column(DateTime(timezone=True), nullable=True)
    login = Column(JSON, nullable=True)
    login_ran_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now(), nullable=True)

    __table_args__ = (
        UniqueConstraint('name', name='uq_session_profiles_name'),
    )
