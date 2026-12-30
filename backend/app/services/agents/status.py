"""
Token and agent status, derived from stored facts and the clock.

An agent is `connected` only after real requests, never because a token
exists: `initialize` alone makes it `connecting`, any later request
`connected`. Without a request for `AGENT_INACTIVE_SECONDS` it reads as
`disconnected`, as it does after the user disconnects it until it sends
the next request. Three failed or refused operations in a row make it
`degraded`. A revoked or expired token wins over everything else.
"""

from datetime import datetime, timedelta

from app.core.clock import aware
from app.models import Agent, AgentToken


DEGRADED_AFTER = 3


def token_status(token: AgentToken, now: datetime) -> str:
    """
    `revoked`, `expired` or `active`.
    """

    if token.revoked_at is not None:
        return 'revoked'

    expires = aware(token.expires_at)

    if expires is not None and expires <= now:
        return 'expired'

    return 'active'


def agent_status(agent: Agent, token: AgentToken, now: datetime, inactive_seconds: int) -> str:
    """
    The status shown for an agent.

    Args:
        agent: Agent row.
        token: Its token.
        now: Current time.
        inactive_seconds: Idle time after which it is disconnected.

    Returns:
        One of disconnected, connecting, connected, degraded, expired,
        revoked. A provider agent is connected while its provider is
        enabled (Phantom reaches it; nothing connects in).
    """

    state = token_status(token, now)

    if state != 'active':
        return state

    if agent.connection_type == 'provider':
        return 'connected' if agent.status == 'connected' else 'disconnected'

    seen = aware(agent.last_seen_at)

    if agent.status == 'disconnected' or seen is None or now - seen > timedelta(seconds=inactive_seconds):
        return 'disconnected'

    if agent.status == 'connecting':
        return 'connecting'

    if (agent.consecutive_failures or 0) >= DEGRADED_AFTER:
        return 'degraded'

    return 'connected'
