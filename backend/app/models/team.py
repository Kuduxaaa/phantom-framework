"""
The agents the user set up, called from conversations
(`docs/agents/team.md`).
"""

from sqlalchemy import JSON, Boolean, Column, ForeignKey, Integer, String, Text, true

from app.models.base import BaseModel


class TeamAgent(BaseModel):
    """
    One agent the user set up.

    Attributes:
        key: Name of a starter agent, null for the user's own.
        duty: What it is for (`app.core.team.duties`).
        prompt: The user's instructions, added to Phantom's framing.
        skills: Skill ids it is told to use.
        access: `read` or `test`, a ceiling under the model's grants.
        provider_id: Model provider, or null for the one the conversation uses.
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
