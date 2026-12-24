"""
Agents that work together, and what they did (`docs/agents/team.md`).

A run is one goal in one vault. It is worked on in steps, each one agent's
turn in a conversation of its own. Claims are what researchers hand in;
each is judged by a verifier who sees only the claim. Messages are what
agents, and the user, told the team while it worked.
"""

import enum

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, false, true

from app.models.base import BaseModel


class TeamStatus(str, enum.Enum):
    """
    Lifecycle of a run or a step. `stopped` is the user, the emergency
    stop or a restart; a step may also be `waiting` for its place.
    """

    WAITING   = 'waiting'
    RUNNING   = 'running'
    COMPLETED = 'completed'
    STOPPED   = 'stopped'
    FAILED    = 'failed'


class TeamAgent(BaseModel):
    """
    One agent the user set up.

    Attributes:
        key: Name of a starter agent, null for the user's own.
        duty: What it does in a team (`app.core.team.duties`).
        prompt: The user's instructions, added to Phantom's framing.
        skills: Skill ids it is told to use.
        access: `read` or `test`, a ceiling under the model's grants.
        provider_id: Model provider, or null for the one the run uses.
    """

    __tablename__ = 'team_agents'

    key = Column(String(32), nullable=True, unique=True)
    name = Column(String(60), nullable=False)
    duty = Column(String(16), nullable=False)
    about = Column(String(200), nullable=False, default='', server_default='')
    prompt = Column(Text, nullable=False, default='', server_default='')
    icon = Column(String(32), nullable=False, default='agent', server_default='agent')
    skills = Column(JSON, nullable=False, default=lambda: [])
    access = Column(String(8), nullable=False, default='read', server_default='read')
    provider_id = Column(Integer, ForeignKey('ai_providers.id', ondelete='SET NULL'), nullable=True)
    model = Column(String(128), nullable=True)
    enabled = Column(Boolean, nullable=False, default=True, server_default=true())


class TeamRun(BaseModel):
    """
    One goal the team works on.

    Attributes:
        phase: `plan`, `research`, `verify`, `report` or `done`.
        agents: Ids of the agents taking part.
        token_limit: Tokens the whole run may use; 0 for no limit.
        unattended: Calls that would ask the user go ahead.
        report: The reporter's text.
    """

    __tablename__ = 'team_runs'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    goal = Column(Text, nullable=False)
    status = Column(String(12), nullable=False, default=TeamStatus.RUNNING.value, server_default=TeamStatus.RUNNING.value)
    phase = Column(String(12), nullable=False, default='plan', server_default='plan')
    agents = Column(JSON, nullable=False, default=lambda: [])
    provider_id = Column(Integer, ForeignKey('ai_providers.id', ondelete='SET NULL'), nullable=True)
    model = Column(String(128), nullable=True)
    token_limit = Column(Integer, nullable=False)
    unattended = Column(Boolean, nullable=False, default=False, server_default=false())
    report = Column(Text, nullable=True)
    error = Column(Text, nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_team_run_vault', 'vault_id', 'id'),
    )


class TeamStep(BaseModel):
    """
    One agent's turn: the plan, a task, a check, an answer or the report.
    The agent's name, duty and icon are kept as they were.
    """

    __tablename__ = 'team_steps'

    run_id = Column(Integer, ForeignKey('team_runs.id', ondelete='CASCADE'), nullable=False)
    agent_id = Column(Integer, ForeignKey('team_agents.id', ondelete='SET NULL'), nullable=True)
    agent_name = Column(String(60), nullable=False)
    duty = Column(String(16), nullable=False)
    icon = Column(String(32), nullable=False)
    kind = Column(String(12), nullable=False)
    title = Column(String(200), nullable=False)
    brief = Column(Text, nullable=False)
    status = Column(String(12), nullable=False, default=TeamStatus.WAITING.value, server_default=TeamStatus.WAITING.value)
    conversation_id = Column(Integer, ForeignKey('agent_conversations.id', ondelete='SET NULL'), nullable=True)
    result = Column(Text, nullable=True)
    error = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        Index('ix_team_step_run', 'run_id', 'id'),
        Index('ix_team_step_conversation', 'conversation_id'),
    )


class TeamClaim(BaseModel):
    """
    A problem a researcher handed in and what became of it: `open`,
    `confirmed`, `refuted` or `inconclusive`.
    """

    __tablename__ = 'team_claims'

    run_id = Column(Integer, ForeignKey('team_runs.id', ondelete='CASCADE'), nullable=False)
    step_id = Column(Integer, ForeignKey('team_steps.id', ondelete='CASCADE'), nullable=False)
    title = Column(String(200), nullable=False)
    detail = Column(Text, nullable=False)
    severity = Column(String(8), nullable=False)
    steps = Column(Text, nullable=False)
    url = Column(Text, nullable=True)
    evidence = Column(JSON, nullable=False, default=lambda: [])
    state = Column(String(12), nullable=False, default='open', server_default='open')
    reason = Column(Text, nullable=True)
    verdict_evidence = Column(JSON, nullable=False, default=lambda: [])
    verified_by = Column(Integer, ForeignKey('team_steps.id', ondelete='SET NULL'), nullable=True)
    finding_id = Column(Integer, ForeignKey('findings.id', ondelete='SET NULL'), nullable=True)

    __table_args__ = (
        Index('ix_team_claim_run', 'run_id', 'id'),
    )


class TeamMessage(BaseModel):
    """
    Something said to the team: by an agent (`step_id`) or the user
    (null); to one agent by name, or `everyone`.
    """

    __tablename__ = 'team_messages'

    run_id = Column(Integer, ForeignKey('team_runs.id', ondelete='CASCADE'), nullable=False)
    step_id = Column(Integer, ForeignKey('team_steps.id', ondelete='SET NULL'), nullable=True)
    sender = Column(String(60), nullable=False)
    recipient = Column(String(60), nullable=False)
    text = Column(Text, nullable=False)

    __table_args__ = (
        Index('ix_team_message_run', 'run_id', 'id'),
    )
