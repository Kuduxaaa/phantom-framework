"""
The read-only resources of the workstation.

Each resource is a snapshot read through the same services as the tools,
redacted by the MCP policy (resources never reveal secrets; use the
detail tools with `reveal_secrets` where the user allows it). Clients on
the 2026-07-28 protocol can listen for `notifications/resources/updated`
on these URIs (`app.mcp.realtime`); every other client polls them.
"""

from typing import Any, Dict, List

from app.core.agents.permissions import Action, Resource
from app.mcp.resources.registry import identifier, resource
from app.mcp.toolkit import Toolkit
from app.mcp.tools.asset_params import asset_result, criteria
from app.repositories import FindingFilter, FlowFilter


RECENT_FLOWS = 50

RECENT_LOG_LINES = 50

VAULTS = 'phantom://vaults'

VAULT = 'phantom://vault/{vault_id}'

VAULT_FLOWS = 'phantom://vault/{vault_id}/flows/recent'

VAULT_FINDINGS = 'phantom://vault/{vault_id}/findings'

VAULT_SCAN = 'phantom://vault/{vault_id}/scan/{scan_id}'

VAULT_SCOPE = 'phantom://vault/{vault_id}/scope'

VAULT_ASSETS = 'phantom://vault/{vault_id}/assets'

VAULT_REPORTS = 'phantom://vault/{vault_id}/reports'

RECENT_ASSETS = 100

PROXY_STATUS = 'phantom://proxy/status'

INTERCEPT_QUEUE = 'phantom://intercept/queue'


def register(toolkit: Toolkit) -> None:
    """
    Register the workstation resources.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    runtime = toolkit.container.proxy

    @resource(
        toolkit, VAULTS, 'vaults', 'Every workspace the token may use, with scope rules and statistics. Changes when a workspace is created, edited or deleted.',
        requires=(Resource.VAULT_META, Action.READ), vault='none',
    )
    async def vaults() -> List[Any]:
        """
        Vault list, only the permitted vaults.
        """

        async with toolkit.services() as services:
            return [vault for vault in await services.vaults.list() if toolkit.permitted(vault.id)]

    @resource(toolkit, VAULT, 'vault', 'One workspace with scope rules and live statistics (targets, findings, active scans).', requires=(Resource.VAULT_META, Action.READ))
    async def vault(vault_id: str) -> Any:
        """
        Vault detail.
        """

        async with toolkit.services() as services:
            return await services.vaults.read(await services.vaults.get(identifier(vault_id, 'vault_id')))

    @resource(toolkit, VAULT_FLOWS, 'recent flows', f'The {RECENT_FLOWS} newest HTTP history entries of a workspace, credentials masked.', requires=(Resource.HTTP_EVIDENCE, Action.READ))
    async def recent_flows(vault_id: str) -> Dict[str, Any]:
        """
        Newest flow summaries.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            flows = await services.proxy.history(identifier(vault_id, 'vault_id'), FlowFilter(limit=RECENT_FLOWS))

        return {'flows': disclosure.flows(flows), **disclosure.marker}

    @resource(toolkit, VAULT_FINDINGS, 'findings', 'Findings of a workspace, most severe first, evidence and PoC masked.', requires=(Resource.FINDINGS, Action.READ))
    async def findings(vault_id: str) -> Dict[str, Any]:
        """
        Finding list.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            rows = await services.findings.list(identifier(vault_id, 'vault_id'), FindingFilter())

        return {'findings': disclosure.findings(rows), **disclosure.marker}

    @resource(toolkit, VAULT_SCAN, 'scan', f'Status, progress and the last {RECENT_LOG_LINES} log lines of a scan.', requires=(Resource.VAULT_META, Action.READ))
    async def scan(vault_id: str, scan_id: str) -> Dict[str, Any]:
        """
        Scan status and log tail.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            detail = await services.scans.detail(identifier(vault_id, 'vault_id'), identifier(scan_id, 'scan_id'))

        result = disclosure.scan(detail.model_dump(mode='json', exclude={'log'}))

        result['log_lines'] = len(detail.log)
        result['log_tail'] = disclosure.log(detail.log[-RECENT_LOG_LINES:])

        return {**result, **disclosure.marker}

    @resource(
        toolkit, VAULT_SCOPE, 'scope', 'A snapshot of the workspace scope: every entry as the program wrote it with whether it applies today, and the engagement rules (active testing, dates, windows, budget, policy version).',
        requires=(Resource.VAULT_META, Action.READ),
    )
    async def scope(vault_id: str) -> Dict[str, Any]:
        """
        Scope entries and engagement rules.
        """

        vault = identifier(vault_id, 'vault_id')

        async with toolkit.services() as services:
            entries = await services.scope.list(vault)
            engagement = await services.engagement.read(vault)

        return {'entries': [row.model_dump(mode='json') for row in entries], 'engagement': engagement.model_dump(mode='json')}

    @resource(
        toolkit, VAULT_ASSETS, 'assets', f'The {RECENT_ASSETS} most recently seen assets of the workspace (accepted and discovered), values masked; being listed never means permission to test.',
        requires=(Resource.WORKSPACE, Action.READ),
    )
    async def assets(vault_id: str) -> Dict[str, Any]:
        """
        Recent inventory page.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            page = await services.assets.inventory.list(identifier(vault_id, 'vault_id'), criteria(None, ['accepted', 'discovered'], None, None, None), 'last_seen', None, RECENT_ASSETS)

        return {'items': [asset_result(item.model_dump(mode='json'), disclosure) for item in page.items], 'total': page.total, **disclosure.marker}

    @resource(toolkit, VAULT_REPORTS, 'reports', 'The workspace reports and drafts without sections: title, status, audience, counts.', requires=(Resource.REPORTS, Action.READ))
    async def reports(vault_id: str) -> Dict[str, Any]:
        """
        Report list.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            items = await services.reports.reports.list(identifier(vault_id, 'vault_id'))

        return {'items': disclosure.reports(items), **disclosure.marker}

    @resource(toolkit, PROXY_STATUS, 'proxy status', 'Proxy listener state, capture workspace, intercept switch and held count.', requires=(Resource.VAULT_META, Action.READ), vault='none')
    async def proxy_status() -> Any:
        """
        Proxy status.
        """

        return runtime.status()

    @resource(toolkit, INTERCEPT_QUEUE, 'intercept queue', 'Intercept switch, options and held messages (URLs masked), oldest first.', requires=(Resource.HTTP_EVIDENCE, Action.READ), vault='proxy')
    async def intercept_queue() -> Dict[str, Any]:
        """
        Intercept state.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            state = disclosure.state(services.intercept.state())

        return {**state, **disclosure.marker}
