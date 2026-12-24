"""
Vault use cases.

An agent changes a vault's scope only with the `vault_meta.update`
grant (`docs/agents/permissions.md`); without it the scope is read only.
"""

import ipaddress

from datetime import datetime, timezone

from typing import Any, Dict, List, Optional, Set, Tuple

from app.core.agents.context import in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.engagement import rules_from
from app.core.scope_entries import same_rules
from app.core.scope_patterns import join_port
from app.core.exceptions import NotFoundError, PermissionDeniedError
from app.models import Vault
from app.repositories.flow_blobs import prune_orphans
from app.repositories import ProxyFlowRepository, ScopeEntryRepository, VaultRepository, rescope_assets
from app.schemas.vault import VaultCreate, VaultRead, VaultStats, VaultUpdate
from app.services.base import BaseService


def default_scope(target_domain: str) -> dict:
    """
    Scope rules of a vault created with its scope on but no rules. With
    the scope off it starts empty.

    Args:
        target_domain: Primary domain of the program.

    Returns:
        Rules covering the domain and all of its subdomains, or only the
        address itself when the primary domain is an IP address.
    """

    domain = target_domain.lower().removeprefix('*.')

    try:
        ipaddress.ip_address(domain)

    except ValueError:
        return {'in': [domain, f'*.{domain}'], 'out': []}

    return {'in': [domain], 'out': []}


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
            'Only the user can widen a workspace scope; agents may narrow it',
            details = {'added_in': sorted(added), 'removed_out': sorted(lifted)},
        )


def scope_on(payload: VaultCreate) -> bool:
    """
    Whether a new vault starts with its scope on: as asked, else when it
    came with rules. One an agent creates always does, since leaving it
    off would authorise every host.
    """

    if in_agent_call():
        return True

    if payload.scope_enabled is not None:
        return payload.scope_enabled

    return payload.scope_rules is not None and bool(payload.scope_rules.include or payload.scope_rules.exclude)


class VaultService(BaseService):
    """
    Create, read, update and delete vaults.
    """

    @property
    def vaults(self) -> VaultRepository:
        """
        Vault repository bound to this unit of work.
        """

        return VaultRepository(self.session)

    async def get(self, vault_id: int) -> Vault:
        """
        Fetch a vault or fail.

        Args:
            vault_id: Vault primary key.

        Returns:
            The vault.

        Raises:
            NotFoundError: If the vault does not exist.
        """

        vault = await self.vaults.get(vault_id)

        if vault is None:
            raise NotFoundError('Workspace', vault_id)

        return vault

    async def read(self, vault: Vault) -> VaultRead:
        """
        Serialise a vault together with its statistics.

        Args:
            vault: Vault entity.

        Returns:
            API representation.
        """

        stats = await self.vaults.statistics(vault.id)

        return VaultRead.model_validate(vault).model_copy(update={'stats': VaultStats(**stats)})

    async def list(self) -> List[VaultRead]:
        """
        List all vaults with statistics.

        Returns:
            Vaults ordered by name.
        """

        return [await self.read(vault) for vault in await self.vaults.list_ordered()]

    async def create(self, payload: VaultCreate) -> VaultRead:
        """
        Create a vault.

        Args:
            payload: Validated input.

        Returns:
            The created vault.

        A vault an agent creates starts with active testing off: its scope
        is the agent's suggestion until the user turns testing on.

        Raises:
            PermissionDeniedError: An agent without `vault_meta.create`.
        """

        require(Resource.VAULT_META, Action.CREATE)

        enabled = scope_on(payload)
        rules = payload.scope_rules.to_rules() if payload.scope_rules else default_scope(payload.target_domain) if enabled and payload.target_domain else {}
        rules = {'in': [], 'out': [], 'in_urls': [], 'out_urls': [], **rules}

        vault = await self.vaults.create({
            'name':          payload.name,
            'platform':      payload.platform,
            'target_domain': payload.target_domain or '',
            'program_url':   str(payload.program_url) if payload.program_url else None,
            'scope_rules':   rules,
            'scope_enabled': enabled,
            'engagement':    {'active_testing': False} if in_agent_call() else None,
            'avatar_color':  payload.avatar_color or None,
        })

        await ScopeEntryRepository(self.session).replace_patterns(vault.id, rules, 'agent' if in_agent_call() else 'user')

        await self.commit()

        result = await self.read(vault)
        await self.announce('vault.created', result.model_dump(mode='json'))

        return result

    async def update(self, vault_id: int, payload: VaultUpdate) -> VaultRead:
        """
        Update a vault.

        Args:
            vault_id: Vault primary key.
            payload: Fields to change.

        Returns:
            The updated vault.

        Raises:
            PermissionDeniedError: An agent without `vault_meta.update` on
                the vault.
        """

        require(Resource.VAULT_META, Action.UPDATE, vault_id)

        vault = await self.get(vault_id)
        changes = payload.model_dump(exclude_unset=True, exclude={'scope_rules', 'scope_enabled', 'program_url'})

        if 'avatar_color' in changes:
            changes['avatar_color'] = changes['avatar_color'] or None

        if 'program_url' in payload.model_fields_set:
            changes['program_url'] = str(payload.program_url) if payload.program_url else None

        before = vault.effective_scope

        if payload.scope_enabled is not None and payload.scope_enabled != vault.scope_enabled:
            if in_agent_call() and not payload.scope_enabled:
                raise PermissionDeniedError('Only the user can turn the scope off')

            changes['scope_enabled'] = payload.scope_enabled

        if payload.scope_rules is not None:
            submitted = payload.scope_rules.to_rules()
            refuse_agent_widening(vault.scope_rules or {}, submitted)

            entries = ScopeEntryRepository(self.session)
            await entries.replace_patterns(vault.id, submitted, 'agent' if in_agent_call() else 'user')
            changes['scope_rules'] = await entries.effective(vault.id, rules_from(vault.engagement).day(datetime.now(timezone.utc)))

        rules_changed = 'scope_rules' in changes and not same_rules(changes['scope_rules'], before)

        if rules_changed or 'scope_enabled' in changes:
            changes['policy_version'] = (vault.policy_version or 1) + 1

        await self.vaults.update(vault, changes)

        rescope = 'scope_rules' in changes or 'scope_enabled' in changes
        rescoped = await self.rescope_history(vault) if rescope else 0
        assets = await rescope_assets(self.session, vault.id, vault.scope) if rescope else []

        await self.commit()

        result = await self.read(vault)
        await self.announce('vault.updated', result.model_dump(mode='json'))

        if rescoped:
            await self.announce('proxy.rescoped', {'vault_id': vault_id, 'changed': rescoped}, vault_id=vault_id)

        if assets:
            await self.announce('asset.updated', {'action': 'scoped', 'vault_id': vault_id, 'count': len(assets), 'ids': [asset_id for asset_id, _old, _new in assets[:100]]}, vault_id=vault_id)

        return result

    async def rescope_history(self, vault: Vault) -> int:
        """
        Re-flag stored history against the vault's current scope, in the
        same transaction as the scope change.

        Scope depends only on the host and port, so each distinct pair is
        checked once and flows are updated in bulk.

        Args:
            vault: Vault with its new scope rules.

        Returns:
            Number of flows whose in-scope flag changed.
        """

        flows = ProxyFlowRepository(self.session)
        scope = vault.scope
        groups: Dict[Tuple[Optional[int], bool], Set[str]] = {}

        for host, port in await flows.distinct_origins(vault.id):
            covered = scope.covers_host(join_port(host, port))
            groups.setdefault((port if scope.limits_ports else None, covered), set()).add(host)

        changed = 0

        for (port, covered), hosts in groups.items():
            changed += await flows.set_in_scope(vault.id, sorted(hosts), covered, port)

        return changed

    async def delete(self, vault_id: int) -> None:
        """
        Delete a vault and everything that belongs to it, including its
        tags, annotations and saved views (ON DELETE CASCADE, same
        statement).

        Args:
            vault_id: Vault primary key.

        Raises:
            PermissionDeniedError: An agent without `vault_meta.delete` on
                the vault.
        """

        require(Resource.VAULT_META, Action.DELETE, vault_id)

        vault = await self.get(vault_id)

        await self.vaults.delete(vault)
        await self.session.flush()
        await prune_orphans(self.session)
        await self.commit()

        await self.announce('vault.deleted', {'id': vault_id})
