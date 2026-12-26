"""
Workspace and target tools.

The workspace is the engagement tested. While its scope is on, the rules
decide which hosts may be added as targets, scanned and replayed against.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.models import PlatformType, TargetStatus, TargetType
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import TargetId
from app.schemas.target import TargetCreate, TargetRead, TargetUpdate
from app.schemas.workspace import ScopeRules, WorkspaceRead, WorkspaceUpdate


ScopePatterns = Annotated[Optional[List[str]], Field(
    description = 'Host patterns such as "example.com" or "*.example.com" (lower-case; * and ? wildcards).',
)]


def scope_rules(include: Optional[List[str]], exclude: Optional[List[str]], current: Dict[str, List[str]]) -> Optional[ScopeRules]:
    """
    Build scope rules, keeping the side that was not given.

    Args:
        include: New in-scope patterns, or None to keep the current ones.
        exclude: New out-of-scope patterns, or None to keep the current ones.
        current: Rules stored on the workspace.

    Returns:
        ScopeRules, or None when neither side changes.
    """

    if include is None and exclude is None:
        return None

    return ScopeRules.model_validate({
        'in':  current.get('in', []) if include is None else include,
        'out': current.get('out', []) if exclude is None else exclude,
    })


def register(toolkit: Toolkit) -> None:
    """
    Register the workspace and target tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('workspace_get', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def workspace_get() -> WorkspaceRead:
        """
        Get the workspace: its name, platform, scope rules and statistics.

        Returns:
            name, platform, target_domain, program_url, scope_rules {in, out},
            scope_enabled, stats {targets, findings, by_severity,
            active_scans, last_activity}.
        """

        async with toolkit.services() as services:
            return await services.workspace.read(await services.workspace.get())

    @toolkit.tool('workspace_update', requires=(Resource.ENGAGEMENT, Action.UPDATE), idempotent=True)
    async def workspace_update(
        name:          Annotated[Optional[str], Field(description='New name.')] = None,
        platform:      Annotated[Optional[PlatformType], Field(description='New platform.')] = None,
        target_domain: Annotated[Optional[str], Field(description='New primary domain.')] = None,
        program_url:   Annotated[Optional[str], Field(description='New program URL; an empty string clears it.')] = None,
        scope_in:      ScopePatterns = None,
        scope_out:     ScopePatterns = None,
        scope_enabled: Annotated[Optional[bool], Field(description='Turn the scope on. Only the user can turn it off.')] = None,
    ) -> WorkspaceRead:
        """
        Change the workspace's name, platform, domain, program URL or scope;
        omitted arguments keep their value.

        scope_in and scope_out replace that side of the scope (out-of-scope
        patterns win) and re-evaluate the history and assets against it.
        Read the current scope with workspace_get first. scope_in lists the
        hosts in scope; scope_out lists hosts kept out of testing, so a
        pattern there excludes that host, the opposite of allowing it.

        You may only narrow the scope: drop a pattern from scope_in, or add
        one to scope_out. Widening -- adding to scope_in, dropping from
        scope_out, or turning the scope off -- is the user's alone and is
        refused. So when the user asks to add, include or allow a host,
        never put it in scope_out: that would exclude it, the opposite of
        what they asked. You cannot widen the scope yourself; tell the user
        to add the host by hand in Overview -> Scope.

        Returns:
            The updated workspace.
        """

        async with toolkit.services() as services:
            workspace = await services.workspace.get()
            changes: Dict[str, Any] = {}

            for key, value in (('name', name), ('platform', platform), ('target_domain', target_domain)):
                if value is not None:
                    changes[key] = value

            if program_url is not None:
                changes['program_url'] = program_url or None

            rules = scope_rules(scope_in, scope_out, workspace.scope_rules or {})

            if rules is not None:
                changes['scope_rules'] = rules

            if scope_enabled is not None:
                changes['scope_enabled'] = scope_enabled

            return await services.workspace.update(WorkspaceUpdate.model_validate(changes))

    @toolkit.tool('target_list', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def target_list(
        status:   Annotated[Optional[TargetStatus], Field(description='Only targets with this status.')] = None,
        search:   Annotated[Optional[str], Field(description='Identifier substring.', max_length=255)] = None,
    ) -> List[TargetRead]:
        """
        List the targets (hosts).

        Returns:
            [Target] with id, identifier, target_type, status, is_wildcard,
            findings_count, last_scanned_at.
        """

        async with toolkit.services() as services:
            return await services.targets.list(status, search)

    @toolkit.tool('target_get', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def target_get(target_id: TargetId) -> TargetRead:
        """
        Get one target.

        Returns:
            Target.
        """

        async with toolkit.services() as services:
            return await services.targets.read(await services.targets.get(target_id))

    @toolkit.tool('target_create', requires=(Resource.ENGAGEMENT, Action.CREATE))
    async def target_create(
        identifier:  Annotated[str, Field(description='Host, URL or wildcard ("api.example.com", "https://x.example.com/a", "*.example.com"); stored as the host.')],
        target_type: Annotated[TargetType, Field(description='Kind of target.')] = TargetType.WEB,
        description: Annotated[Optional[str], Field(description='Free-text notes.')] = None,
    ) -> TargetRead:
        """
        Add a target after checking it against the workspace scope.

        Fails with code "out_of_scope" when the scope is on and leaves the host out,
        "approval_required" when the scope is off and the user has to approve the host first, and
        "conflict" when it already exists. Wildcard targets can be
        recorded but not scanned; add concrete hosts to scan them.

        Returns:
            The created target.
        """

        payload = TargetCreate.model_validate({
            'identifier':  identifier,
            'target_type': target_type,
            'description': description,
        })

        async with toolkit.services() as services:
            return await services.targets.create(payload)

    @toolkit.tool('target_update', requires=(Resource.ENGAGEMENT, Action.UPDATE), idempotent=True)
    async def target_update(
        target_id:   TargetId,
        target_type: Annotated[Optional[TargetType], Field(description='New kind.')] = None,
        status:      Annotated[Optional[TargetStatus], Field(description='New status.')] = None,
        description: Annotated[Optional[str], Field(description='New notes.')] = None,
        tech_stack:  Annotated[Optional[List[str]], Field(description='Technologies, replaces the list.')] = None,
    ) -> TargetRead:
        """
        Change a target; omitted arguments keep their value.

        Returns:
            The updated target.
        """

        changes = {
            key: value
            for key, value in (
                ('target_type', target_type),
                ('status',      status),
                ('description', description),
                ('tech_stack',  tech_stack),
            )
            if value is not None
        }

        async with toolkit.services() as services:
            return await services.targets.update(target_id, TargetUpdate.model_validate(changes))

    @toolkit.tool('target_delete', requires=(Resource.ENGAGEMENT, Action.DELETE), destructive=True)
    async def target_delete(target_id: TargetId) -> Dict[str, Any]:
        """
        Delete a target together with its scans and findings.

        Returns:
            {deleted: target_id}.
        """

        async with toolkit.services() as services:
            await services.targets.delete(target_id)

        return {'deleted': target_id}
