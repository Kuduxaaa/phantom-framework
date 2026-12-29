"""
Refusals the services share.
"""

from app.core.agents.context import in_agent_call
from app.core.exceptions import PermissionDeniedError


def user_only(action: str) -> None:
    """
    Refuse an agent call.

    Args:
        action: What was asked for, as the start of a sentence.

    Raises:
        PermissionDeniedError: The call comes from an agent.
    """

    if in_agent_call():
        raise PermissionDeniedError(f'{action} is a decision for the user', details={'action': action})
