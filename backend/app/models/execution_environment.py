"""
A private execution environment (`docs/guides/execution-environments.md`):
an approved scan worker with its own token (stored as its SHA-256, with a
short prefix to recognise it), the workspace it may scan and the networks it
may reach. Disabled environments cannot claim work.
"""

from sqlalchemy import JSON, Boolean, Column, DateTime, Integer, String, func, true

from app.database import Base


class ExecutionEnvironment(Base):
    __tablename__ = 'execution_environments'

    id = Column(Integer, primary_key=True)
    name = Column(String(80), nullable=False)
    token_hash = Column(String(64), nullable=False, unique=True)
    token_prefix = Column(String(12), nullable=False)
    networks = Column(JSON, nullable=False, default=list)
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
