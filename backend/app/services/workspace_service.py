"""
Workspace use cases.

An agent changes a workspace's scope only with the `engagement.update`
grant (`docs/agents/permissions.md`); without it the scope is read only.
"""

from datetime import datetime, timezone

from typing import Any, Dict, Optional, Set, Tuple

from app.core.agents.context import in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.engagement import rules_from
from app.core.scope_entries import same_rules
from app.core.scope_patterns import join_port
from app.core.exceptions import PermissionDeniedError
from app.models import Workspace, current_workspace
from app.repositories import ProxyFlowRepository, ScopeEntryRepository, WorkspaceRepository, rescope_assets
from app.schemas.workspace import WorkspaceRead, WorkspaceStats, WorkspaceUpdate
from app.services.base import BaseService


def refuse_agent_widening(before: Dict[str, Any], after: Dict[str, Any]) -> None:
    """
    Refuse an agent that would widen a scope: adding an inclusion or
    removing an exclusion authorises testing more, which is the user's
    decision. Narrowing (removing an inclusion, adding an exclusion) is
    allowed.

    Raises:
        PermissionDeniedError: An agent call that widens the scope.
    """

    if not in_agent_call():
        return

    added = set(after.get('in') or []) - set(before.get('in') or [])
    lifted = set(before.get('out') or []) - set(after.get('out') or [])

    if added or lifted:
        raise PermissionDeniedError(
            'Only the user can widen a workspace scope; agents may narrow it. Ask the user to add the host in Overview -> Scope, and do not exclude it instead.',
            details = {'added_in': sorted(added), 'removed_out': sorted(lifted)},
        )


class WorkspaceService(BaseService):
    """
    Read and update the workspace.
    """

    @property
    def settings(self) -> WorkspaceRepository:
        """
        Workspace repository bound to this unit of work.
        """

        return WorkspaceRepository(self.session)

    async def get(self) -> Workspace:
        """
        The workspace, made when it is missing.
        """

        return await current_workspace(self.session)

    async def read(self, workspace: Workspace) -> WorkspaceRead:
        """
        Serialise a workspace together with its statistics.

        Args:
            workspace: Workspace entity.

        Returns:
            API representation.
        """

        stats = await self.settings.statistics()

        return WorkspaceRead.model_validate(workspace).model_copy(update={'stats': WorkspaceStats(**stats)})

    async def update(self, payload: WorkspaceUpdate) -> WorkspaceRead:
        """
        Update a workspace.

        Args:
            payload: Fields to change.

        Returns:
            The updated workspace.

        Raises:
            PermissionDeniedError: An agent without `engagement.update`.
        """

        require(Resource.ENGAGEMENT, Action.UPDATE)

        workspace = await self.get()
        changes = payload.model_dump(exclude_unset=True, exclude={'scope_rules', 'scope_enabled', 'program_url'})

        if 'program_url' in payload.model_fields_set:
            changes['program_url'] = str(payload.program_url) if payload.program_url else None

        before = workspace.effective_scope

        if payload.scope_enabled is not None and payload.scope_enabled != workspace.scope_enabled:
            if in_agent_call() and not payload.scope_enabled:
                raise PermissionDeniedError('Only the user can turn the scope off')

            changes['scope_enabled'] = payload.scope_enabled

        if payload.scope_rules is not None:
            submitted = payload.scope_rules.to_rules()
            refuse_agent_widening(workspace.scope_rules or {}, submitted)

            entries = ScopeEntryRepository(self.session)
            await entries.replace_patterns(submitted, 'agent' if in_agent_call() else 'user')
            changes['scope_rules'] = await entries.effective(rules_from(workspace.engagement).day(datetime.now(timezone.utc)))

        rules_changed = 'scope_rules' in changes and not same_rules(changes['scope_rules'], before)

        if rules_changed or 'scope_enabled' in changes:
            changes['policy_version'] = (workspace.policy_version or 1) + 1

        await self.settings.update(workspace, changes)

        rescope = 'scope_rules' in changes or 'scope_enabled' in changes
        rescoped = await self.rescope_history(workspace) if rescope else 0
        assets = await rescope_assets(self.session, workspace.scope) if rescope else []

        await self.commit()

        result = await self.read(workspace)
        await self.announce('workspace.updated', result.model_dump(mode='json'))

        if rescoped:
            await self.announce('proxy.rescoped', {'changed': rescoped})

        if assets:
            await self.announce('asset.updated', {'action': 'scoped', 'count': len(assets), 'ids': [asset_id for asset_id, _old, _new in assets[:100]]})

        return result

    async def rescope_history(self, workspace: Workspace) -> int:
        """
        Re-flag stored history against the workspace's current scope, in the
        same transaction as the scope change.

        Each distinct host and port is checked once and its flows are
        updated in bulk; on a host a URL rule names the path decides too,
        so those flows are checked one by one.

        Args:
            workspace: Workspace with its new scope rules.

        Returns:
            Number of flows whose in-scope flag changed.
        """

        flows = ProxyFlowRepository(self.session)
        scope = workspace.scope
        groups: Dict[Tuple[Optional[int], bool], Set[str]] = {}

        by_path = scope.url_hosts if scope.enabled else frozenset()

        for host, port in await flows.distinct_origins():
            if host in by_path:
                continue

            covered = scope.covers_host(join_port(host, port))
            groups.setdefault((port if scope.limits_ports else None, covered), set()).add(host)

        changed = 0

        for (port, covered), hosts in groups.items():
            changed += await flows.set_in_scope(sorted(hosts), covered, port)

        if by_path:
            changed += await flows.rescope_paths(sorted(by_path), scope)

        return changed
