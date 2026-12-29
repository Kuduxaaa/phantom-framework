"""
The system framing tells an agent that may record findings to persist a
confirmed vulnerability with finding_create, so proven work joins the
findings and reports instead of staying in the chat. An agent without the
grant is told it cannot, and to write the vulnerability in its answer.
"""

from types import SimpleNamespace

from app.core.agents.permissions import GrantSet
from app.core.agents.principal import Principal, PrincipalKind
from app.services.providers.turns.framing import HISTORY_MESSAGES, history, limits_text, system_text


def agent(grants: dict) -> Principal:
    """
    An agent principal holding `grants`.
    """

    return Principal(kind=PrincipalKind.AGENT, grants=GrantSet.parse(grants), agent_id=1, token_id=1, token_label='t', transport='mcp')


def test_an_agent_that_can_record_is_told_to_record_a_confirmed_vulnerability() -> None:
    """
    With findings.create, the framing asks the agent to call finding_create
    for a confirmed vulnerability, and does not say it cannot.
    """

    system = system_text(agent({'findings': ['read', 'create']}), None, '', autonomous=True)

    assert 'finding_create' in system
    assert 'confirm a vulnerability' in system
    assert 'You cannot record findings' not in system


def test_an_agent_without_the_grant_is_told_to_write_it_in_the_answer() -> None:
    """
    Without findings.create, the limits say recording is off and the
    vulnerability goes in the answer.
    """

    limits = limits_text(agent({'findings': ['read']}))

    assert 'You cannot record findings' in limits
    assert 'write a confirmed vulnerability in your answer' in limits


def said(sender: str, content: str) -> SimpleNamespace:
    """
    A stored text message from `sender`.
    """

    return SimpleNamespace(type='text', streaming=False, sender_kind=sender, content=content, refs=[], share_sensitive=False)


def test_a_long_run_of_work_keeps_the_request_it_answers() -> None:
    """
    When the provider wrote more messages since the user last spoke than
    the history holds, the user's request still opens the history instead
    of the provider's text being dropped for want of a user message.
    """

    rows = [said('user', 'test the login form')] + [said('provider', f'step {number}') for number in range(HISTORY_MESSAGES + 5)] + [said('user', 'Please try again.')]

    messages, _withheld = history(rows, agent({}))

    assert messages[0].role == 'user' and messages[0].text == 'test the login form'
    assert messages[-1].text == 'Please try again.'
    assert messages[-2].text == f'step {HISTORY_MESSAGES + 4}'
