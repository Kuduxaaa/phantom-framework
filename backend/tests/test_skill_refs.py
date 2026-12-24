"""
Skills picked in the composer travel as `skill` references: ids only,
with a line asking the agent to load them with `skill_get`, on the
Claude Code channel and in a model provider's request alike. An agent
that may not read skills does not see them.
"""

import pytest

from app.core.agents.permissions import GrantSet
from app.core.agents.principal import Principal, PrincipalKind
from app.core.bridge.refs import Ref, visible_refs
from app.mcp.channel.text import SKILL_HINT as CHANNEL_HINT, refs_line
from app.models import AgentMessage
from app.services.providers.turns.framing import SKILL_HINT, user_text


def agent(grants: dict) -> Principal:
    """
    An agent principal holding `grants`.
    """

    return Principal(kind=PrincipalKind.AGENT, grants=GrantSet.parse(grants), agent_id=1, token_id=1, token_label='t', transport='mcp')


def test_skill_reference_takes_a_slug() -> None:
    """
    A skill reference is a string id; an over-long one is refused.
    """

    assert Ref(kind='skill', id='finding-validation').record() == {'kind': 'skill', 'id': 'finding-validation'}

    with pytest.raises(ValueError):
        Ref(kind='skill', id='x' * 65)


def test_channel_asks_to_load_picked_skills() -> None:
    """
    The channel line lists the skill and adds the loading hint only when one is attached.
    """

    assert refs_line([{'kind': 'skill', 'id': 'finding-validation'}]) == f'Attached: skill:finding-validation\n{CHANNEL_HINT}'
    assert CHANNEL_HINT not in refs_line([{'kind': 'flow', 'id': 3}])


def test_provider_request_carries_ids_and_hint_never_text() -> None:
    """
    A provider sees the skill id and the hint; one without skills.read sees neither.
    """

    message = AgentMessage(content='Validate this', refs=[{'kind': 'skill', 'id': 'finding-validation'}, {'kind': 'finding', 'id': 4}], share_sensitive=False)

    text, withheld = user_text(message, agent({'skills': ['read'], 'findings': ['read']}))

    assert '- skill finding-validation' in text and SKILL_HINT in text and withheld == 0

    blind = agent({'findings': ['read']})
    text, _ = user_text(message, blind)

    assert 'skill' not in text and visible_refs(blind, message.refs) == [{'kind': 'finding', 'id': 4}]
