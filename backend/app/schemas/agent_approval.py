"""
Agent approvals (`docs/guides/agent-approvals.md`).
"""

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict

from app.schemas.common import UTCDateTime


class ApprovalMode(BaseModel):
    """
    `ask`: an agent's scan, Intruder attack or a browser step that
    changes data waits for the user's
    approval; `allowed`: agents start them within scope, the engagement
    rules and their quotas.
    """

    mode: Literal['ask', 'allowed']


class ApprovalDecision(BaseModel):
    approve: bool


class AgentApprovalRead(BaseModel):
    """
    One request: which agent asked to start what against which host,
    and what became of it (`pending`, `approved`, `denied`, `used`,
    `expired`).
    """

    model_config = ConfigDict(from_attributes=True)

    id:          int
    vault_id:    int
    operation:   str
    host:        str
    detail:      Optional[str] = None
    agent_id:    Optional[int] = None
    agent_label: Optional[str] = None
    status:      str
    created_at:  UTCDateTime
    decided_at:  Optional[UTCDateTime] = None
    used_at:     Optional[UTCDateTime] = None
    expires_at:  UTCDateTime
