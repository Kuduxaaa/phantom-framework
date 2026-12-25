"""
Scope entry tools (`docs/guides/workspace.md`). Agents read every entry and
may narrow the scope: add exclusions and remove inclusions. Adding an
inclusion, lifting an exclusion or editing an entry is the user's.
"""

from typing import Annotated, Any, Dict, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit
from app.schemas.scope import ScopeEntryInput


def register(toolkit: Toolkit) -> None:
    """
    Register the scope tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('scope_entries', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def scope_entries() -> Dict[str, Any]:
        """
        Every scope entry of the workspace as the program wrote it: value, kind (host, wildcard, ip, cidr, url, app, other), include or exclude, bounty eligibility, source, the provider's wording (note), dates, and whether it applies today. App and other entries authorise no traffic; url entries cover only their path prefix.

        Returns:
            {entries: [{id, value, kind, effect, eligibility, source, note,
            starts_on, ends_on, actor, created_at, in_effect}]}.
        """

        async with toolkit.services() as services:
            rows = await services.scope.list()

        return {'entries': [row.model_dump(mode='json') for row in rows]}

    @toolkit.tool('scope_exclude', requires=(Resource.ENGAGEMENT, Action.UPDATE))
    async def scope_exclude(
        value:    Annotated[str, Field(min_length=1, max_length=2048, description='Host, *.suffix, IP, CIDR or URL prefix to exclude from testing (take out of scope).')],
        note:     Annotated[Optional[str], Field(max_length=1000, description='Why, in a sentence.')] = None,
    ) -> Dict[str, Any]:
        """
        Take something out of the workspace's scope (narrowing is all an agent may do). Recorded with actor "agent".

        This excludes the host from testing. When the user asks to add, include or allow a host -- that is widening the scope, which only the user can do -- never call this tool: it does the opposite. Tell the user to add the host by hand in Overview -> Scope.

        Returns:
            The entry as scope_entries lists it.
        """

        async with toolkit.services() as services:
            row = await services.scope.add(ScopeEntryInput(value=value, effect='exclude', note=note))

        return row.model_dump(mode='json')

    @toolkit.tool('scope_entry_remove', requires=(Resource.ENGAGEMENT, Action.UPDATE), destructive=True)
    async def scope_entry_remove(
        entry_id: Annotated[int, Field(ge=1)],
    ) -> Dict[str, int]:
        """
        Remove an inclusion from the workspace's scope (narrowing). Removing an exclusion is refused: only the user widens a scope.

        Returns:
            {removed: entry_id}.
        """

        async with toolkit.services() as services:
            await services.scope.remove(entry_id)

        return {'removed': entry_id}
