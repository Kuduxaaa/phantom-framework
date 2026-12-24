"""
Vault and target tools.

A vault is one program or engagement. While its scope is on, the rules
decide which hosts may be added as targets, scanned and replayed against.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.models import PlatformType, TargetStatus, TargetType
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import TargetId, VaultId
from app.schemas.target import TargetCreate, TargetRead, TargetUpdate
from app.schemas.vault import ScopeRules, VaultCreate, VaultRead, VaultUpdate


ScopePatterns = Annotated[Optional[List[str]], Field(
    description = 'Host patterns such as "example.com" or "*.example.com" (lower-case; * and ? wildcards).',
)]


def scope_rules(include: Optional[List[str]], exclude: Optional[List[str]], current: Dict[str, List[str]]) -> Optional[ScopeRules]:
    """
    Build scope rules, keeping the side that was not given.

    Args:
        include: New in-scope patterns, or None to keep the current ones.
        exclude: New out-of-scope patterns, or None to keep the current ones.
        current: Rules stored on the vault.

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
    Register the vault and target tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('vault_list', requires=(Resource.VAULT_META, Action.READ), vault='none', read_only=True)
    async def vault_list() -> List[VaultRead]:
        """
        List every vault this token may use, with its scope rules and
        statistics.

        Use it to find the vault id that every other tool needs.

        Returns:
            [Vault] with id, name, platform, target_domain, program_url,
            scope_rules {in, out}, scope_enabled, stats {targets, findings, by_severity,
            active_scans, last_activity}.
        """

        async with toolkit.services() as services:
            return [vault for vault in await services.vaults.list() if toolkit.permitted(vault.id)]

    @toolkit.tool('vault_get', requires=(Resource.VAULT_META, Action.READ), read_only=True)
    async def vault_get(vault_id: VaultId) -> VaultRead:
        """
        Get one vault with its scope rules and statistics.

        Returns:
            Vault.
        """

        async with toolkit.services() as services:
            return await services.vaults.read(await services.vaults.get(vault_id))

    @toolkit.tool('vault_create', requires=(Resource.VAULT_META, Action.CREATE), vault='all')
    async def vault_create(
        name:          Annotated[str, Field(description='Display name of the program or engagement.')],
        target_domain: Annotated[str, Field(description='Primary domain or IP of the program, e.g. "example.com".')],
        platform:      Annotated[PlatformType, Field(description='Bug bounty platform.')] = PlatformType.CUSTOM,
        program_url:   Annotated[Optional[str], Field(description='Program page URL.')] = None,
        scope_in:      ScopePatterns = None,
        scope_out:     ScopePatterns = None,
    ) -> VaultRead:
        """
        Create a vault.

        When neither scope_in nor scope_out is given the scope defaults to the
        target domain and all of its subdomains (or only the address for an
        IP). Out-of-scope patterns win over in-scope patterns.

        Returns:
            The created vault.
        """

        payload = VaultCreate.model_validate({
            'name':          name,
            'target_domain': target_domain,
            'platform':      platform,
            'program_url':   program_url,
            'scope_rules':   scope_rules(scope_in, scope_out, {}),
        })

        async with toolkit.services() as services:
            return await services.vaults.create(payload)

    @toolkit.tool('vault_update', requires=(Resource.VAULT_META, Action.UPDATE), idempotent=True)
    async def vault_update(
        vault_id:      VaultId,
        name:          Annotated[Optional[str], Field(description='New name.')] = None,
        platform:      Annotated[Optional[PlatformType], Field(description='New platform.')] = None,
        target_domain: Annotated[Optional[str], Field(description='New primary domain.')] = None,
        program_url:   Annotated[Optional[str], Field(description='New program URL; an empty string clears it.')] = None,
        scope_in:      ScopePatterns = None,
        scope_out:     ScopePatterns = None,
        scope_enabled: Annotated[Optional[bool], Field(description='Turn the scope on. Only the user can turn it off.')] = None,
    ) -> VaultRead:
        """
        Change a vault's name, platform, domain, program URL or scope;
        omitted arguments keep their value.

        scope_in and scope_out replace that side of the scope (out-of-scope
        patterns win) and re-evaluate the history and assets against it.
        Read the current scope with vault_get first.

        Returns:
            The updated vault.
        """

        async with toolkit.services() as services:
            vault = await services.vaults.get(vault_id)
            changes: Dict[str, Any] = {}

            for key, value in (('name', name), ('platform', platform), ('target_domain', target_domain)):
                if value is not None:
                    changes[key] = value

            if program_url is not None:
                changes['program_url'] = program_url or None

            rules = scope_rules(scope_in, scope_out, vault.scope_rules or {})

            if rules is not None:
                changes['scope_rules'] = rules

            if scope_enabled is not None:
                changes['scope_enabled'] = scope_enabled

            return await services.vaults.update(vault_id, VaultUpdate.model_validate(changes))

    @toolkit.tool('vault_delete', requires=(Resource.VAULT_META, Action.DELETE), destructive=True)
    async def vault_delete(vault_id: VaultId) -> Dict[str, Any]:
        """
        Delete a vault with all of its targets, scans, findings and HTTP history.

        This cannot be undone. Confirm with the user first.

        Returns:
            {deleted: vault_id}.
        """

        async with toolkit.services() as services:
            await services.vaults.delete(vault_id)

        return {'deleted': vault_id}

    @toolkit.tool('target_list', requires=(Resource.VAULT_META, Action.READ), read_only=True)
    async def target_list(
        vault_id: VaultId,
        status:   Annotated[Optional[TargetStatus], Field(description='Only targets with this status.')] = None,
        search:   Annotated[Optional[str], Field(description='Identifier substring.', max_length=255)] = None,
    ) -> List[TargetRead]:
        """
        List the targets (hosts) of a vault.

        Returns:
            [Target] with id, identifier, target_type, status, is_wildcard,
            findings_count, last_scanned_at.
        """

        async with toolkit.services() as services:
            return await services.targets.list(vault_id, status, search)

    @toolkit.tool('target_get', requires=(Resource.VAULT_META, Action.READ), read_only=True)
    async def target_get(vault_id: VaultId, target_id: TargetId) -> TargetRead:
        """
        Get one target of a vault.

        Returns:
            Target.
        """

        async with toolkit.services() as services:
            return await services.targets.read(await services.targets.get(vault_id, target_id))

    @toolkit.tool('target_create', requires=(Resource.VAULT_META, Action.CREATE))
    async def target_create(
        vault_id:    VaultId,
        identifier:  Annotated[str, Field(description='Host, URL or wildcard ("api.example.com", "https://x.example.com/a", "*.example.com"); stored as the host.')],
        target_type: Annotated[TargetType, Field(description='Kind of target.')] = TargetType.WEB,
        description: Annotated[Optional[str], Field(description='Free-text notes.')] = None,
    ) -> TargetRead:
        """
        Add a target to a vault after checking it against the vault scope.

        Fails with code "out_of_scope" when the scope is on and leaves the host out, and
        "conflict" when the vault already has it. Wildcard targets can be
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
            return await services.targets.create(vault_id, payload)

    @toolkit.tool('target_update', requires=(Resource.VAULT_META, Action.UPDATE), idempotent=True)
    async def target_update(
        vault_id:    VaultId,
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
            return await services.targets.update(vault_id, target_id, TargetUpdate.model_validate(changes))

    @toolkit.tool('target_delete', requires=(Resource.VAULT_META, Action.DELETE), destructive=True)
    async def target_delete(vault_id: VaultId, target_id: TargetId) -> Dict[str, Any]:
        """
        Delete a target together with its scans and findings.

        Returns:
            {deleted: target_id}.
        """

        async with toolkit.services() as services:
            await services.targets.delete(vault_id, target_id)

        return {'deleted': target_id}
