"""
Proxy control, upstream TLS, intercept, HTTP history and replay endpoints.
"""

from dataclasses import asdict
from pathlib import Path
from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Query
from fastapi.responses import FileResponse, Response

from app.api.deps import BodyExports, ContainerDep, Intercept, Proxy
from app.api.v1.connections.guard import UserOnly
from app.core.exceptions import InvalidValueError
from app.core.annotations.limits import MAX_QUERY_HOSTS, MAX_QUERY_METHODS, MAX_QUERY_TAGS, MAX_SEARCH_LENGTH
from app.repositories import FlowFilter
from app.schemas.intercept import (
    InterceptEdit,
    InterceptItemDetail,
    InterceptReleased,
    InterceptReleaseResult,
    InterceptRulesUpdate,
    InterceptRuleTest,
    InterceptRuleTestResult,
    InterceptState,
    InterceptUpdate,
)
from app.schemas.proxy_protocols import ProxyProtocols
from app.schemas.proxy import (
    BodyPart,
    FlowClearResult,
    FlowDetail,
    FlowSummary,
    HostSummary,
    ProxyControl,
    ProxyListenSettings,
    ProxyListenUpdate,
    ProxyCaInfo,
    ProxyStatus,
    ReplayRequest,
)
from app.schemas.annotations.view_query import Host as HostParam, Method as MethodParam, StatusClass
from app.schemas.upstream_tls import UpstreamTLSSettings, UpstreamTLSUpdate


router = APIRouter(tags=['proxy'])


@router.get('/proxy/status', response_model=ProxyStatus)
async def proxy_status(container: ContainerDep) -> ProxyStatus:
    """
    Current proxy state.
    """

    return container.proxy.status()


@router.post('/proxy/start', response_model=ProxyStatus)
async def start_proxy(payload: ProxyControl, container: ContainerDep) -> ProxyStatus:
    """
    Start capturing traffic into a vault.
    """

    return await container.proxy.start(payload.vault_id)


@router.post('/proxy/stop', response_model=ProxyStatus)
async def stop_proxy(container: ContainerDep) -> ProxyStatus:
    """
    Stop the proxy listener.
    """

    return await container.proxy.stop()


@router.put('/proxy/vault', response_model=ProxyStatus)
async def set_proxy_vault(payload: ProxyControl, container: ContainerDep) -> ProxyStatus:
    """
    Route captured traffic to another vault.
    """

    return await container.proxy.set_vault(payload.vault_id)


@router.get('/proxy/settings', response_model=ProxyListenSettings)
async def proxy_settings(container: ContainerDep) -> ProxyListenSettings:
    """
    Listener address and the local interfaces it may bind to.
    """

    return container.proxy.listen_settings()


@router.put('/proxy/settings', response_model=ProxyListenSettings)
async def update_proxy_settings(payload: ProxyListenUpdate, container: ContainerDep) -> ProxyListenSettings:
    """
    Change the listener address; a running proxy moves to it immediately.
    """

    return await container.proxy.configure(payload.host, payload.port)


@router.get('/proxy/tls', response_model=UpstreamTLSSettings)
async def upstream_tls(container: ContainerDep) -> UpstreamTLSSettings:
    """
    Upstream TLS verification settings used by the proxy, replay and scans.
    """

    return container.proxy.tls.settings()


@router.put('/proxy/tls', response_model=UpstreamTLSSettings)
async def update_upstream_tls(payload: UpstreamTLSUpdate, container: ContainerDep) -> UpstreamTLSSettings:
    """
    Replace the upstream TLS settings.

    Certificates are verified by default. Exceptions (`insecure_hosts`,
    `allow_insecure`) skip verification and are meant for authorized
    targets only; `ca_bundle` trusts an extra CA instead.
    """

    return await container.proxy.tls.configure(payload)


@router.get('/proxy/protocols', response_model=ProxyProtocols)
async def proxy_protocols(container: ContainerDep) -> ProxyProtocols:
    """
    HTTP versions the proxy offers inside CONNECT tunnels.
    """

    return container.proxy.protocols.current()


@router.put('/proxy/protocols', response_model=ProxyProtocols, dependencies=UserOnly)
async def update_proxy_protocols(payload: ProxyProtocols, container: ContainerDep) -> ProxyProtocols:
    """
    Turn HTTP/2 inside tunnels on or off; new tunnels use the choice.
    """

    return await container.proxy.protocols.configure(payload)


@router.get('/proxy/intercept', response_model=InterceptState)
async def intercept_state(intercept: Intercept) -> InterceptState:
    """
    Intercept switch, options, filter rules and the messages waiting for a
    decision.
    """

    return intercept.state()


@router.put('/proxy/intercept', response_model=InterceptState)
async def update_intercept(payload: InterceptUpdate, intercept: Intercept) -> InterceptState:
    """
    Turn interception on or off and change its options.

    Turning it off forwards every held message unchanged.
    """

    return await intercept.update(payload)


@router.put('/proxy/intercept/rules', response_model=InterceptState)
async def update_intercept_rules(payload: InterceptRulesUpdate, intercept: Intercept) -> InterceptState:
    """
    Replace the intercept filter rules with a full ordered list.

    Held messages the new rules no longer select are forwarded unchanged.
    """

    return await intercept.set_rules(payload)


@router.post('/proxy/intercept/rules/test', response_model=InterceptRuleTestResult)
async def test_intercept_rules(payload: InterceptRuleTest, intercept: Intercept) -> InterceptRuleTestResult:
    """
    Run one rule, a rule list or the saved rules against a sample message.
    """

    return intercept.test_rules(payload)


@router.post('/proxy/intercept/release', response_model=InterceptReleaseResult)
async def release_intercepted(intercept: Intercept) -> InterceptReleaseResult:
    """
    Forward every held message unchanged.
    """

    return await intercept.release()


@router.get('/proxy/intercept/items/{item_id}', response_model=InterceptItemDetail)
async def intercepted_item(item_id: int, intercept: Intercept) -> InterceptItemDetail:
    """
    One held message with headers and body.
    """

    return intercept.item(item_id)


@router.post('/proxy/intercept/items/{item_id}/forward', response_model=InterceptReleased)
async def forward_intercepted(
    item_id:   int,
    intercept: Intercept,
    payload:   Optional[InterceptEdit] = None,
) -> InterceptReleased:
    """
    Forward a held message, optionally edited.
    """

    return await intercept.forward(item_id, payload)


@router.post('/proxy/intercept/items/{item_id}/drop', response_model=InterceptReleased)
async def drop_intercepted(item_id: int, intercept: Intercept) -> InterceptReleased:
    """
    Drop a held message; the client receives a 502.
    """

    return await intercept.drop(item_id)


@router.get('/proxy/ca.pem', response_class=FileResponse)
async def download_ca(container: ContainerDep) -> FileResponse:
    """
    Download the interception CA certificate (public part only).
    """

    path = Path(container.proxy.certs.ca_cert_path)

    return FileResponse(path, media_type='application/x-pem-file', filename='phantom-ca.pem')


@router.get('/proxy/ca', response_model=ProxyCaInfo)
async def ca_status(container: ContainerDep) -> ProxyCaInfo:
    """
    Fingerprint and validity of the interception CA, and whether it should
    be regenerated.
    """

    return ProxyCaInfo(**asdict(container.proxy.certs.info()))


@router.post('/proxy/ca/regenerate', response_model=ProxyCaInfo, dependencies=UserOnly)
async def regenerate_ca(container: ContainerDep) -> ProxyCaInfo:
    """
    Replace the interception CA with a new one (user only).

    Browsers must trust the new certificate; sites are signed by it from
    the next connection on.
    """

    info = container.proxy.certs.regenerate()

    await container.bus.emit('proxy.ca', {'fingerprint': info.fingerprint})

    return ProxyCaInfo(**asdict(info))


@router.get('/vaults/{vault_id}/flows', response_model=List[FlowSummary])
async def list_flows(
    vault_id:     int,
    proxy:        Proxy,
    before_id:    Optional[int] = None,
    in_scope:     Optional[bool] = None,
    host:         Annotated[Optional[List[HostParam]], Query(max_length=MAX_QUERY_HOSTS)] = None,
    method:       Annotated[Optional[List[MethodParam]], Query(max_length=MAX_QUERY_METHODS)] = None,
    status_class: Annotated[Optional[List[StatusClass]], Query(max_length=5)] = None,
    search:       Optional[str] = Query(default=None, max_length=MAX_SEARCH_LENGTH),
    tag:          Annotated[Optional[List[int]], Query(max_length=MAX_QUERY_TAGS)] = None,
    bookmarked:   Optional[bool] = None,
    kind:         Optional[Literal['http', 'websocket']] = None,
    view_id:      Optional[int] = None,
    sort:         Literal['id', 'method', 'host', 'status', 'size', 'duration'] = 'id',
    order:        Literal['asc', 'desc'] = 'desc',
    sort_value:   Optional[str] = Query(default=None, max_length=255),
    limit:        int = Query(default=200, ge=1, le=1000),
) -> List[FlowSummary]:
    """
    Page through HTTP history, newest first, filtered on the server.

    `host`, `method`, `status_class` and `tag` repeat (any of the values);
    different filters and the saved view `view_id` must all hold. Each
    summary carries its `bookmarked` flag and `tag_ids`; `kind=websocket`
    keeps WebSocket sessions only, each with its `websocket` summary.

    `sort` orders by a column instead of capture order (`order` asc or
    desc, ties by id). The next page of a sorted list passes the last
    row's id as `before_id` and its sort value as `sort_value`; for `id`
    `before_id` alone is the cursor in either direction.
    """

    if sort != 'id' and before_id is not None and sort_value is None:
        raise InvalidValueError('A sorted page needs sort_value with before_id', details={'field': 'sort_value'})

    if sort in ('status', 'size', 'duration') and sort_value is not None and not sort_value.lstrip('-').isdigit():
        raise InvalidValueError(f'sort_value must be a whole number when sorting by {sort}', details={'field': 'sort_value'})

    criteria = FlowFilter(
        before_id      = before_id,
        in_scope       = in_scope,
        hosts          = host or [],
        methods        = method or [],
        status_classes = status_class or [],
        search         = search,
        tag_ids        = tag or [],
        bookmarked     = bookmarked,
        kind           = kind,
        view_id        = view_id,
        sort           = sort,
        descending     = order == 'desc',
        sort_value     = sort_value,
        limit          = limit,
    )

    return await proxy.history(vault_id, criteria)


@router.get('/vaults/{vault_id}/flows/hosts', response_model=List[HostSummary])
async def list_hosts(vault_id: int, proxy: Proxy) -> List[HostSummary]:
    """
    Hosts seen in HTTP history.
    """

    return await proxy.hosts(vault_id)


@router.get('/vaults/{vault_id}/flows/{flow_id}', response_model=FlowDetail)
async def get_flow(vault_id: int, flow_id: int, proxy: Proxy) -> FlowDetail:
    """
    Full request and response of one flow.
    """

    return await proxy.get(vault_id, flow_id)


@router.get('/vaults/{vault_id}/flows/{flow_id}/body/{part}', response_class=Response)
async def download_body(
    vault_id: int,
    flow_id:  int,
    part:     BodyPart,
    exports:  BodyExports,
    decoded:  bool           = False,
    reveal:   Optional[bool] = None,
) -> Response:
    """
    Raw stored bytes of a body, or their decoded copy, as a download.

    The export redaction policy applies: by default credentials are masked
    (a coded body is then served decoded), `reveal` records the user's
    choice when the policy asks, and a policy that always redacts refuses
    `reveal=true`. `X-Phantom-Redacted` says which one was served.

    Captured content is attacker-controlled, so it is always served as an
    attachment with nosniff and a sandbox CSP: it can never render or run
    in the workstation's origin.
    """

    body, redacted = await exports.download(vault_id, flow_id, part, decoded, reveal)

    return Response(
        content    = body.data,
        media_type = body.media_type,
        headers    = {
            'Content-Disposition':     f'attachment; filename="{body.filename}"',
            'X-Content-Type-Options':  'nosniff',
            'Content-Security-Policy': "sandbox; default-src 'none'",
            'Cache-Control':           'no-store',
            'X-Phantom-Redacted':      'true' if redacted else 'false',
        },
    )


@router.delete('/vaults/{vault_id}/flows', response_model=FlowClearResult)
async def clear_flows(vault_id: int, proxy: Proxy) -> FlowClearResult:
    """
    Delete the vault's HTTP history, except evidence of findings.
    """

    return await proxy.clear(vault_id)


@router.post('/vaults/{vault_id}/replay', response_model=FlowDetail)
async def replay(vault_id: int, payload: ReplayRequest, proxy: Proxy) -> FlowDetail:
    """
    Send a request from the replay tool; it is recorded in history.
    """

    return await proxy.replay(vault_id, payload)
