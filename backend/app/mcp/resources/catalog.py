"""
The read-only resources of the workstation.

Each resource is a snapshot read through the same services as the tools,
redacted by the MCP policy (resources never reveal secrets; use the
detail tools with `reveal_secrets` where the user allows it). Clients on
the 2026-07-28 protocol can listen for `notifications/resources/updated`
on these URIs (`app.mcp.realtime`); every other client polls them.
"""

from typing import Any, Dict

from app.core.agents.permissions import Action, Resource
from app.mcp.resources.registry import identifier, resource
from app.mcp.toolkit import Toolkit
from app.mcp.tools.asset_params import asset_result, criteria
from app.repositories import FindingFilter, FlowFilter


RECENT_FLOWS = 50

RECENT_LOG_LINES = 50

WORKSPACE = 'phantom://workspace'

RECENT_FLOW_LIST = 'phantom://flows/recent'

FINDINGS = 'phantom://findings'

SCAN = 'phantom://scan/{scan_id}'

SCOPE = 'phantom://scope'

ASSETS = 'phantom://assets'

REPORTS = 'phantom://reports'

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

    @resource(toolkit, WORKSPACE, 'workspace', 'The workspace: scope rules and live statistics (targets, findings, active scans).', requires=(Resource.ENGAGEMENT, Action.READ))
    async def workspace() -> Any:
        """
        The workspace.
        """

        async with toolkit.services() as services:
            return await services.workspace.read(await services.workspace.get())

    @resource(toolkit, RECENT_FLOW_LIST, 'recent flows', f'The {RECENT_FLOWS} newest HTTP history entries, credentials masked.', requires=(Resource.HTTP_EVIDENCE, Action.READ))
    async def recent_flows() -> Dict[str, Any]:
        """
        Newest flow summaries.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            flows = await services.proxy.history(FlowFilter(limit=RECENT_FLOWS))

        return {'flows': disclosure.flows(flows), **disclosure.marker}

    @resource(toolkit, FINDINGS, 'findings', 'Findings, most severe first, evidence and PoC masked.', requires=(Resource.FINDINGS, Action.READ))
    async def findings() -> Dict[str, Any]:
        """
        Finding list.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            rows = await services.findings.list(FindingFilter())

        return {'findings': disclosure.findings(rows), **disclosure.marker}

    @resource(toolkit, SCAN, 'scan', f'Status, progress and the last {RECENT_LOG_LINES} log lines of a scan.', requires=(Resource.ENGAGEMENT, Action.READ))
    async def scan(scan_id: str) -> Dict[str, Any]:
        """
        Scan status and log tail.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            detail = await services.scans.detail(identifier(scan_id, 'scan_id'))

        result = disclosure.scan(detail.model_dump(mode='json', exclude={'log'}))

        result['log_lines'] = len(detail.log)
        result['log_tail'] = disclosure.log(detail.log[-RECENT_LOG_LINES:])

        return {**result, **disclosure.marker}

    @resource(
        toolkit, SCOPE, 'scope', 'A snapshot of the workspace scope: every entry as the program wrote it with whether it applies today, and the engagement rules (active testing, dates, windows, budget, policy version).',
        requires=(Resource.ENGAGEMENT, Action.READ),
    )
    async def scope() -> Dict[str, Any]:
        """
        Scope entries and engagement rules.
        """

        async with toolkit.services() as services:
            entries = await services.scope.list()
            engagement = await services.engagement.read()

        return {'entries': [row.model_dump(mode='json') for row in entries], 'engagement': engagement.model_dump(mode='json')}

    @resource(
        toolkit, ASSETS, 'assets', f'The {RECENT_ASSETS} most recently seen assets of the workspace (accepted and discovered), values masked; being listed never means permission to test.',
        requires=(Resource.WORKSPACE, Action.READ),
    )
    async def assets() -> Dict[str, Any]:
        """
        Recent inventory page.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            page = await services.assets.inventory.list(criteria(None, ['accepted', 'discovered'], None, None, None), 'last_seen', None, RECENT_ASSETS)

        return {'items': [asset_result(item.model_dump(mode='json'), disclosure) for item in page.items], 'total': page.total, **disclosure.marker}

    @resource(toolkit, REPORTS, 'reports', 'The workspace reports and drafts without sections: title, status, audience, counts.', requires=(Resource.REPORTS, Action.READ))
    async def reports() -> Dict[str, Any]:
        """
        Report list.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            items = await services.reports.reports.list()

        return {'items': disclosure.reports(items), **disclosure.marker}

    @resource(toolkit, PROXY_STATUS, 'proxy status', 'Proxy listener state, intercept switch and held count.', requires=(Resource.ENGAGEMENT, Action.READ))
    async def proxy_status() -> Any:
        """
        Proxy status.
        """

        return runtime.status()

    @resource(toolkit, INTERCEPT_QUEUE, 'intercept queue', 'Intercept switch, options and held messages (URLs masked), oldest first.', requires=(Resource.HTTP_EVIDENCE, Action.READ))
    async def intercept_queue() -> Dict[str, Any]:
        """
        Intercept state.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            state = disclosure.state(services.intercept.state())

        return {**state, **disclosure.marker}
