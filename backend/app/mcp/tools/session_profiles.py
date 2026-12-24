"""
Session profile tools (`docs/guides/session-profiles.md`). Agents see a
workspace's test identities by name, role and health, never their values,
and can run a profile's health check; creating or changing identities
stays with the user.
"""

from typing import Annotated, Any, Dict

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit


def register(toolkit: Toolkit) -> None:
    """
    Register the session profile tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('session_profile_list', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def session_profile_list() -> Dict[str, Any]:
        """
        The workspace's test identities: name, role, header names, cookie scopes, health. Values and hints are never returned.

        Returns:
            {profiles: [{id, name, role, headers, cookies, check, health, health_note}]}.
        """

        async with toolkit.services() as services:
            rows = await services.session_profiles.list()

        return {'profiles': [row.model_dump(mode='json') for row in rows]}

    @toolkit.tool('session_profile_check', requires=(Resource.TESTING, Action.EXECUTE))
    async def session_profile_check(profile_id: Annotated[int, Field(ge=1)]) -> Dict[str, Any]:
        """
        Run a profile's health check request (in scope, under the engagement rules, recorded in history) and return its health.

        Returns:
            The profile with health healthy, expired or failing and a note.
        """

        async with toolkit.services() as services:
            return (await services.session_profiles.check(profile_id)).model_dump(mode='json')
