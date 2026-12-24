"""
Asset sync, import, export and graph endpoints (`docs/guides/assets.md`).

Registered before the inventory routes, so `/assets/sync` or
`/assets/graph` are never read as an asset id. `X-Phantom-Redacted`
says whether an export masked credentials and `X-Phantom-Entries` how
many assets it holds.
"""

from typing import Optional

from fastapi import APIRouter, Query, Response

from app.api.deps import Assets, ContainerDep, Proxy
from app.api.v1.assets.params import Filter
from app.core.assets.limits import DEFAULT_GRAPH_NODES, MAX_GRAPH_DEPTH, MAX_GRAPH_NODES
from app.api.v1.connections.guard import UserOnly
from app.schemas.assets import GraphRead, ImportRequest, ImportResult, IntrospectRequest, IntrospectResult, CertificateResult, PortScanRequest, PortScanResult, ProbeRequest, ProbeResult, ResolveRequest, ResolveResult, ScriptAnalysis, SubdomainRequest, SubdomainResult, SyncResult, WebSocketResult
from app.services.assets.introspect import introspect
from app.core.assets.ports import PORTS
from app.runtime.safety import refuse_if_halted
from app.services.assets.ports import scan_workspace
from app.services.assets.probe import probe_hosts
from app.services.assets.certificates import collect as collect_certificates
from app.services.assets.websockets import find_websockets
from app.services.assets.scripts import analyze_scripts
from app.services.assets.resolve import find_subdomains, resolve_workspace
from app.schemas.assets.fields import ExportFormat


router = APIRouter(prefix='/assets', tags=['assets'])


@router.post('/sync', response_model=SyncResult)
async def sync_assets(assets: Assets) -> SyncResult:
    """
    Read what is new in the workspace's research data (targets, scans,
    findings, and up to 20,000 flows past the watermark) into the
    inventory. Announces `assets.synced`.
    """

    return await assets.sync.sync()


@router.post('/rebuild', response_model=SyncResult)
async def rebuild_assets(assets: Assets) -> SyncResult:
    """
    Recompute the derived evidence from all research data; reviews,
    custom fields, notes, imports and manual entries stay.
    """

    return await assets.sync.sync(rebuild=True)


@router.post('/import', response_model=ImportResult)
async def import_assets(payload: ImportRequest, assets: Assets) -> ImportResult:
    """
    Import a CSV, JSON or OpenAPI inventory; `dry_run` (default true)
    previews without saving.
    """

    return await assets.imports.run(payload)


@router.post('/resolve', response_model=ResolveResult, dependencies=UserOnly)
async def resolve_assets(payload: ResolveRequest, assets: Assets) -> ResolveResult:
    """
    Resolve the workspace's in-scope names through the system resolver and
    import the addresses as discovered assets linked to their names.
    """

    await assets.inventory.workspace()
    resolution, imported = await resolve_workspace(assets, payload.names)

    return ResolveResult(resolved=resolution.resolved, failed=resolution.failed, records=resolution.zone, imported=imported)


@router.post('/graphql-introspection', response_model=IntrospectResult, dependencies=UserOnly)
async def introspect_graphql(payload: IntrospectRequest, assets: Assets, proxy: Proxy) -> IntrospectResult:
    """
    Ask a GraphQL endpoint for its schema (a scope-checked replay, kept in
    history) and import it as a GraphQL inventory.
    """

    outcome = await introspect(proxy, assets, payload.url)

    return IntrospectResult(flow_id=outcome.flow.id, status_code=outcome.flow.status_code, imported=outcome.imported, reason=outcome.reason)


@router.post('/certificates', response_model=CertificateResult, dependencies=UserOnly)
async def collect_workspace_certificates(payload: ProbeRequest, assets: Assets, container: ContainerDep) -> CertificateResult:
    """
    Read the TLS certificates of the workspace's in-scope HTTPS services (one
    handshake each, under the scope and engagement rules) into the
    inventory.
    """

    refuse_if_halted(container.safety, 'scan')

    workspace = await assets.inventory.workspace()

    return CertificateResult(**await collect_certificates(assets, workspace, container.engagement, payload.hosts))


@router.post('/websockets', response_model=WebSocketResult, dependencies=UserOnly)
async def find_workspace_websockets(payload: ProbeRequest, assets: Assets, container: ContainerDep) -> WebSocketResult:
    """
    Try a WebSocket upgrade on common paths of the workspace's in-scope web
    services (scope, excluded networks and engagement rules checked per
    host) and add the ones that upgrade to the inventory.
    """

    refuse_if_halted(container.safety, 'scan')

    workspace = await assets.inventory.workspace()

    return WebSocketResult(**await find_websockets(assets, workspace, container.engagement, payload.hosts))


@router.post('/probe', response_model=ProbeResult, dependencies=UserOnly)
async def probe_web_services(payload: ProbeRequest, assets: Assets, proxy: Proxy) -> ProbeResult:
    """
    GET / of each in-scope host as a recorded replay, then sync the
    inventory so the answers' technologies and services are read.
    """

    await assets.inventory.workspace()
    result, synced = await probe_hosts(proxy, assets, payload.hosts)

    return ProbeResult(
        answered = [{'host': host, 'url': url, 'status': status} for host, url, status in result.answered],
        failed   = [{'host': host, 'reason': reason} for host, reason in result.failed],
        synced   = synced,
    )


@router.post('/ports', response_model=PortScanResult, dependencies=UserOnly)
async def scan_workspace_ports(payload: PortScanRequest, assets: Assets, container: ContainerDep) -> PortScanResult:
    """
    Connect-scan common ports of the workspace's in-scope hosts (scope,
    excluded networks and engagement rules checked per host) and import
    the open ones as services.
    """

    refuse_if_halted(container.safety, 'scan')

    workspace = await assets.inventory.workspace()
    result, imported = await scan_workspace(assets, workspace, container.engagement, payload.hosts)

    return PortScanResult(
        scanned  = result.scanned,
        open     = result.open,
        ports    = len(PORTS),
        skipped  = [{'host': host, 'reason': reason} for host, reason in result.skipped],
        imported = imported,
    )


@router.post('/subdomains', response_model=SubdomainResult, dependencies=UserOnly)
async def find_workspace_subdomains(payload: SubdomainRequest, assets: Assets) -> SubdomainResult:
    """
    Try common names under the workspace's in-scope domains and import those
    that resolve; wildcard domains are reported and skipped.
    """

    await assets.inventory.workspace()
    discovery, imported = await find_subdomains(assets, payload.domains)

    return SubdomainResult(domains=discovery.domains, tried=discovery.tried, found=discovery.found, wildcard=discovery.wildcard, imported=imported)


@router.post('/scripts', response_model=ScriptAnalysis, dependencies=UserOnly)
async def analyze_script_endpoints(assets: Assets) -> ScriptAnalysis:
    """
    Read the JavaScript in the workspace's history and add the endpoints it
    names as discovered assets; nothing is sent.
    """

    workspace = await assets.inventory.workspace()
    result = await analyze_scripts(assets.session, workspace)

    return ScriptAnalysis(**result)


@router.get('/export')
async def export_assets(
    assets:   Assets,
    criteria: Filter,
    format:   ExportFormat = 'json',
    reveal:   Optional[bool] = None,
) -> Response:
    """
    The filtered inventory as JSON, CSV or a CycloneDX 1.6 BOM under the export redaction
    policy (`reveal` answers an `ask` policy).
    """

    export = await assets.exports.export(criteria, format, reveal)

    return Response(
        content    = export.data,
        media_type = export.media_type,
        headers    = {
            'Content-Disposition':    f'attachment; filename="{export.filename}"',
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control':          'no-store',
            'X-Phantom-Redacted':     'true' if export.redacted else 'false',
            'X-Phantom-Entries':      str(export.count),
        },
    )


@router.get('/graph', response_model=GraphRead)
async def asset_graph(
    assets:           Assets,
    criteria:         Filter,
    focus:            Optional[int] = Query(default=None, ge=1),
    depth:            int = Query(default=1, ge=1, le=MAX_GRAPH_DEPTH),
    limit:            int = Query(default=DEFAULT_GRAPH_NODES, ge=1, le=MAX_GRAPH_NODES),
    include_findings: bool = True,
    include_targets:  bool = False,
) -> GraphRead:
    """
    Nodes and typed edges around a focus asset (`focus`, `depth` up to
    3) or of the assets the filter selects; bounded, read-only.
    """

    return await assets.graph.graph(criteria, focus, depth, limit, include_findings, include_targets)
