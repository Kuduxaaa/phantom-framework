import enum

from typing import Any, Dict

from sqlalchemy import (
    Column,
    Integer,
    String,
    JSON,
    Boolean,
    Enum as SaEnum
)

from app.core.scope import ScopePolicy
from app.models.base import BaseModel


class PlatformType(str, enum.Enum):
    """
    Enum representing supported bug bounty platforms.
    """

    HACKERONE = 'hackerone'
    BUGCROWD  = 'bugcrowd'
    INTIGRITI = 'intigriti'
    YESWEHACK = 'yeswehack'
    CUSTOM    = 'custom'


class Vault(BaseModel):
    """
    Represents a research program (bug bounty program or engagement).

    A vault is the context of the whole workstation: targets, scans,
    findings, proxy traffic and notes all belong to one vault. Scope rules
    are stored as JSON with "in" and "out" wildcard pattern lists, for
    example {"in": ["*.example.com"], "out": ["dev.example.com"]}; they
    apply only while `scope_enabled` is on, which the user decides.
    Engagement rules (`app.core.engagement`) are stored as JSON too, null
    meaning everything is allowed; `policy_version` grows with every
    change to the scope or the rules and is recorded with each decision.
    """

    __tablename__ = 'vaults'

    name = Column(String(255), nullable=False, index=True)
    platform = Column(SaEnum(PlatformType), default=PlatformType.CUSTOM, nullable=False)
    target_domain = Column(String(255), nullable=False)
    program_url = Column(String(255), nullable=True)
    scope_rules = Column(JSON, nullable=False, default=lambda: {'in': [], 'out': []})
    scope_enabled = Column(Boolean, nullable=False, default=False, server_default='0')
    engagement = Column(JSON, nullable=True)
    policy_version = Column(Integer, nullable=False, default=1, server_default='1')
    data_policy = Column(JSON, nullable=True)
    avatar_color = Column(String(7), nullable=True)
    avatar_version = Column(Integer, nullable=True)

    def __repr__(self) -> str:
        """
        Return developer-friendly representation.
        """

        return f'<Workspace {self.name} ({self.platform})>'

    def __str__(self) -> str:
        """
        Return user-friendly representation.
        """

        return f'<Workspace "{self.name}" on {self.platform}>'

    @property
    def scope(self) -> ScopePolicy:
        """
        Scope policy built from the stored rules, allowing every host
        while the scope is off.

        Returns:
            Immutable ScopePolicy for this vault.
        """

        return ScopePolicy.from_rules(self.effective_scope)

    @property
    def effective_scope(self) -> Dict[str, Any]:
        """
        The stored rules with whether they apply, as handed to a remote
        worker and recorded with a finding.
        """

        return {**(self.scope_rules or {}), 'enabled': bool(self.scope_enabled)}

    def is_in_scope(self, domain: str) -> bool:
        """
        Check if a domain or URL is in scope for this vault.

        Args:
            domain: Host, URL or wildcard identifier.

        Returns:
            True if it matches an in-scope pattern and no out-of-scope one.
        """

        return self.scope.allows(domain)

    def is_out_scope(self, domain: str) -> bool:
        """
        Check if a domain or URL is out of scope.

        Args:
            domain: Host, URL or wildcard identifier.

        Returns:
            True if the domain is not in scope.
        """

        return not self.is_in_scope(domain)
