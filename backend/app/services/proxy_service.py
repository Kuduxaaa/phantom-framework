"""
HTTP history and replay use cases.
"""

from typing import Any, Callable, Dict, List, Optional

import httpx

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.events import EventBus
from app.core.exceptions import InvalidValueError, NotFoundError, ScopeViolationError
from app.core.intruder.request import host_of
from app.core.scope import extract_host
from app.core.scope_resolve import resolved_refusal
from app.models import AnnotationKind, FlowKind, FlowSource, ProxyFlow
from app.repositories import AnnotationMarkRepository, AnnotationRepository, FlowFilter, ProxyFlowRepository, WsSessionRepository
from app.runtime.flows import BodyContent, body_content, detail, flow_values, summary
from app.runtime.replay import ReplayCall, perform, start_exchange
from app.runtime.safety import SafetyRuntime, refuse_if_halted
from app.schemas.proxy import BodyPart, FlowClearResult, FlowDetail, FlowSummary, HostSummary, ReplayRequest
from app.services.annotations import SavedViewService
from app.services.base import BaseService
from app.services.capture import CaptureService
from app.services.upstream_tls_service import UpstreamTLSService
from app.services.vault_service import VaultService


class ProxyService(BaseService):
    """
    Browse, clear and replay a vault's HTTP history.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, safety: Optional[SafetyRuntime] = None, engagement: Optional[Any] = None):
        super().__init__(session, bus)

        self.vaults = VaultService(session, bus)
        self.safety = safety
        self.engagement = engagement

    @property
    def flows(self) -> ProxyFlowRepository:
        """
        Flow repository bound to this unit of work.
        """

        return ProxyFlowRepository(self.session)

    @property
    def annotations(self) -> AnnotationRepository:
        """
        Annotation repository bound to this unit of work.
        """

        return AnnotationRepository(self.session)

    async def history(self, vault_id: int, criteria: FlowFilter) -> List[FlowSummary]:
        """
        Page through HTTP history.

        Filters, tags, bookmarks and the saved view (`view_id`) are all
        evaluated by the database in the same keyset query. Each summary
        carries its bookmark and tag ids, read for the whole page in one
        more query.

        Args:
            vault_id: Owning vault.
            criteria: Filters and cursor.

        Returns:
            Flow summaries, newest first.

        Raises:
            NotFoundError: `view_id` is not a history view of this vault.
        """

        await self.vaults.get(vault_id)

        criteria = await self.resolve(vault_id, criteria)
        flows = await self.flows.page_for_vault(vault_id, criteria)
        marks = await AnnotationMarkRepository(self.session).marks(vault_id, AnnotationKind.FLOW, [flow.id for flow in flows])
        sessions = await WsSessionRepository(self.session).for_flows([flow.id for flow in flows if flow.kind == FlowKind.WEBSOCKET.value])

        return [summary(flow, marks.get(flow.id), sessions.get(flow.id)) for flow in flows]

    async def resolve(self, vault_id: int, criteria: FlowFilter) -> FlowFilter:
        """
        Load the saved view a filter names into its criteria.

        Args:
            vault_id: Owning vault.
            criteria: Filters, possibly with `view_id`.

        Returns:
            The same criteria with `views` filled.

        Raises:
            NotFoundError: `view_id` is not a history view of this vault.
        """

        if criteria.view_id is not None:
            criteria.views = [await SavedViewService(self.session, self.bus).history_match(vault_id, criteria.view_id)]

        return criteria

    async def owned(self, vault_id: int, flow_id: int) -> ProxyFlow:
        """
        Load a flow of a vault.

        Args:
            vault_id: Owning vault.
            flow_id: Flow primary key.

        Returns:
            ProxyFlow entity.

        Raises:
            NotFoundError: If the flow is not in this vault.
        """

        flow = await self.flows.get(flow_id)

        if flow is None or flow.vault_id != vault_id:
            raise NotFoundError('Flow', flow_id)

        return flow

    async def get(self, vault_id: int, flow_id: int) -> FlowDetail:
        """
        Full exchange for one flow.

        Args:
            vault_id: Owning vault.
            flow_id: Flow primary key.

        Returns:
            Flow detail.

        Raises:
            NotFoundError: If the flow is not in this vault.
        """

        flow = await self.owned(vault_id, flow_id)
        session = None

        if flow.kind == FlowKind.WEBSOCKET.value:
            session = await WsSessionRepository(self.session).for_flow(flow_id)

        result = detail(flow, session)
        found = await self.annotations.for_objects(vault_id, AnnotationKind.FLOW, [flow_id])

        if not found:
            return result

        return result.model_copy(update={
            'bookmarked': bool(found[0].bookmarked),
            'tag_ids':    found[0].tag_ids,
            'note':       found[0].note,
        })

    async def body(self, vault_id: int, flow_id: int, part: BodyPart, decoded: bool) -> BodyContent:
        """
        Stored bytes of a request or response body, for download.

        Args:
            vault_id: Owning vault.
            flow_id: Flow primary key.
            part: 'request' or 'response'.
            decoded: Remove content codings (bounded) before returning.

        Returns:
            Body bytes with media type and file name.

        Raises:
            NotFoundError: If the flow is not in this vault or has no such body.
        """

        content = body_content(await self.owned(vault_id, flow_id), part, decoded)

        if content is None:
            raise NotFoundError(f'{part.capitalize()} body of flow', flow_id)

        return content

    async def hosts(self, vault_id: int) -> List[HostSummary]:
        """
        Hosts seen in the vault's history.

        Args:
            vault_id: Owning vault.

        Returns:
            Hosts with request counts.
        """

        await self.vaults.get(vault_id)

        return [
            HostSummary(host=host, in_scope=in_scope, count=count)
            for host, in_scope, count in await self.flows.hosts_for_vault(vault_id)
        ]

    async def clear(self, vault_id: int) -> FlowClearResult:
        """
        Delete the vault's HTTP history and the annotations of its flows,
        in one transaction. Flows linked to a finding are its evidence
        and are kept.

        Args:
            vault_id: Owning vault.

        Returns:
            Number of deleted flows and of flows kept as evidence.

        Raises:
            PermissionDeniedError: An agent without `http_evidence.delete`
                on the vault, like deleting single flows.
        """

        require(Resource.HTTP_EVIDENCE, Action.DELETE, vault_id)

        await self.vaults.get(vault_id)

        deleted, kept = await self.flows.clear_vault(vault_id)
        await self.commit()

        await self.announce('proxy.cleared', {'deleted': deleted, 'kept': kept}, vault_id=vault_id)

        return FlowClearResult(deleted=deleted, kept=kept)

    async def replay(self, vault_id: int, payload: ReplayRequest, scrub: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None) -> FlowDetail:
        """
        Send a request from the replay tool and record it in history.

        Network failures are recorded on the flow (error field) rather than
        raised, exactly like captured traffic. The upstream certificate is
        checked under the saved upstream TLS policy (`proxy.tls`); a
        verification failure is recorded with the same message the proxy
        uses.

        The response is read with `aiter_raw()`, so the stored body is the
        wire representation (transfer framing removed, content codings kept)
        and agrees with the stored Content-Encoding header, exactly like a
        flow captured by the proxy. `response.content` would hold httpx's
        decoded body next to the original header, which is inconsistent.
        Decoding happens only for display. The whole response is read so the
        recorded size is exact; only the first `max_body_bytes` (capture
        settings, `docs/guides/proxy/capture.md`) are kept. Replayed flows are always
        recorded: the capture filter applies to proxied traffic only.

        Args:
            vault_id: Owning vault.
            payload: Request to send.
            scrub: Rewrites the flow before it is recorded (a login recipe
                replaces the credentials it sent with references).

        Returns:
            The recorded flow.

        Raises:
            ScopeViolationError: If the URL host or the Host header is
                out of scope.
            InvalidValueError: If the URL is invalid or a header name is
                not ASCII.
            EngagementHaltedError: The emergency stop is on.
            EngagementRefusedError: The vault's engagement rules refuse it.
        """

        refuse_if_halted(self.safety, 'replay')

        vault = await self.vaults.get(vault_id)
        url = payload.url if '://' in payload.url else f'https://{payload.url}'

        try:
            parsed = httpx.URL(url)

        except httpx.InvalidURL as error:
            raise InvalidValueError(f'Invalid URL: {error}', details={'field': 'url'}) from error

        if not extract_host(url):
            raise InvalidValueError('The URL names no valid host', details={'field': 'url'})

        if not vault.scope.allows(url):
            raise ScopeViolationError(extract_host(url) or url, vault.name)

        named = next((value for name, value in payload.headers if name.strip().lower() == 'host' and not vault.scope.covers_host(host_of(value) or value)), None)

        if named is not None:
            raise ScopeViolationError(named, vault.name)

        if await resolved_refusal(vault.scope, extract_host(url)):
            raise ScopeViolationError(extract_host(url) or url, vault.name)

        if self.engagement is not None:
            await self.engagement.authorize(vault, 'replay', url, count=1)

        body = payload.body.encode('utf-8') if payload.body else b''
        request_headers = [(name, value) for name, value in payload.headers if name.lower() != 'content-length']

        call = ReplayCall(
            method  = payload.method.upper(),
            url     = url,
            headers = request_headers,
            wire    = wire_header_pairs(request_headers),
            body    = body,
            timeout = payload.timeout,
        )

        body_limit = await CaptureService(self.session, self.bus).body_limit()
        policy = await UpstreamTLSService(self.session, self.bus).policy()
        exchange = await perform(call, start_exchange(call, parsed, body_limit), policy)

        values = flow_values(exchange, vault_id, vault.scope, FlowSource.REPLAY)
        flow = await self.flows.add(ProxyFlow(**(scrub(values) if scrub is not None else values)))
        await self.commit()

        await self.announce('proxy.flow', summary(flow).model_dump(mode='json'), vault_id=vault_id)

        return detail(flow)


def wire_header_pairs(headers: List[tuple]) -> List[tuple]:
    """
    Encode replay headers for the wire.

    Values are sent as UTF-8 bytes, so a researcher can send non-ASCII
    header values exactly as written instead of failing on encoding.
    Names must be ASCII tokens.

    Args:
        headers: (name, value) string pairs.

    Returns:
        (name, value) byte pairs.

    Raises:
        InvalidValueError: If a header name is not ASCII.
    """

    encoded = []

    for name, value in headers:
        if not name.isascii():
            raise InvalidValueError(f'Header name {name!r} must be ASCII', details={'header': name})

        encoded.append((name.encode('ascii'), value.encode('utf-8')))

    return encoded
