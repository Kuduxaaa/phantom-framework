"""
Code sources (`docs/guides/findings.md`, "Source code"): a Git
repository checked for secrets, unsafe use of input and
known-vulnerable packages, the same way an uploaded zip is. A
credential, when given, is encrypted with the configuration key and
never leaves the backend in plain text.
"""

from sqlalchemy import Column, DateTime, Integer, String, Text, func

from app.database import Base


class CodeSource(Base):
    __tablename__ = 'code_sources'

    id = Column(Integer, primary_key=True)
    name = Column(String(120), nullable=False, unique=True)
    url = Column(String(1000), nullable=False)
    secrets = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
