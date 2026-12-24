"""
What was done in a browser session
(`docs/guides/research-browser.md`): one row per step, with the requests,
console messages and dialogs it caused. Its picture is a file under the
browser directory.
"""

from sqlalchemy import Boolean, Column, ForeignKey, Index, Integer, JSON, String, Text, false

from app.models.base import BaseModel


class BrowserStep(BaseModel):
    """
    One step.

    Attributes:
        session: Session name (`main` or an account).
        actor: `agent` or `user`.
        agent_label: Which agent.
        action: `open`, `click`, `fill`, `select`, `press`, `hover`,
            `scroll`, `back`, `forward`, `reload`, `wait` or `prove`.
        target: What was acted on, in words; typed passwords never.
        url: Address after the step.
        status: `done`, `held` (waits for the user) or `failed`.
        note: Why it was held or failed.
        requests: `[{method, url, kind, status, flow_id?, held?, blocked?, error?}]`.
        console: `[{level, text}]`.
        dialogs: `[{type, message, url}]`.
        proof: The dialog text that shows code from the address ran.
        picture: A picture was kept.
    """

    __tablename__ = 'browser_steps'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    session = Column(String(64), nullable=False)
    actor = Column(String(8), nullable=False, default='user', server_default='user')
    agent_label = Column(String(120), nullable=True)
    action = Column(String(16), nullable=False)
    target = Column(String(500), nullable=True)
    url = Column(String(2048), nullable=True)
    title = Column(String(300), nullable=True)
    status = Column(String(8), nullable=False, default='done', server_default='done')
    note = Column(Text, nullable=True)
    requests = Column(JSON, nullable=False, default=lambda: [])
    console = Column(JSON, nullable=False, default=lambda: [])
    dialogs = Column(JSON, nullable=False, default=lambda: [])
    proof = Column(String(500), nullable=True)
    picture = Column(Boolean, nullable=False, default=False, server_default=false())
    duration_ms = Column(Integer, nullable=False, default=0, server_default='0')

    __table_args__ = (
        Index('ix_browser_step_vault', 'vault_id', 'id'),
    )
