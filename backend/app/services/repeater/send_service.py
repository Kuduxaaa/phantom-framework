"""
Sending a tab and cancelling a send in flight.

A send goes through the same exchange as `/replay` (`app.runtime.replay`):
the workspace scope, the upstream TLS policy and UTF-8 header values on the
wire, recorded in history as a replay flow. Before anything is sent, the
destination and the Host header must be in scope and, inside an MCP
call, the destination may not be the workstation's own control plane;
a refused send records nothing. With `follow_redirects`, every hop is
checked the same way and a refused hop ends the send with its reason.

Every send that ended is written as one `repeater_sends` row with the
exact request revision it sent. A cancelled send records no flow. Past
`MAX_SENDS_PER_TAB`, the oldest sends of the tab are pruned; their flows
stay in history.
"""

import asyncio
import time

from dataclasses import replace
from datetime import datetime, timezone
from typing import NamedTuple, Optional, Tuple

import httpx

from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError, ScopeViolationError
from app.core.intruder import OutgoingRequest, RequestError
from app.core.redaction import in_agent_call
from app.core.redirects import answered
from app.core.repeater import outgoing
from app.core.repeater.limits import MAX_SENDS_PER_TAB
from app.core.scope_resolve import resolved_refusal
from app.core.sessions.profile import ProfileValues, apply_profile
from app.core.wire_url import wire_target
from app.mcp.guards import refuse_workstation_control
from app.models import FlowSource, ProxyFlow, RepeaterSend, RepeaterTab, SendStatus, Workspace
from app.repositories import ProxyFlowRepository
from app.runtime.flows import detail, flow_values, summary
from app.runtime.intruder.checks import Destinations, normalized
from app.runtime.replay import ReplayCall, perform, start_exchange
from app.runtime.engagement import scope_checked
from app.runtime.safety import refuse_if_halted
from app.schemas.repeater import CancelResult, SendRequest, SendResult
from app.services.capture import CaptureService
from app.services.payloads import current_actor
from app.services.proxy_service import wire_header_pairs
from app.services.repeater.access import EVENT, RepeaterAccess
from app.services.repeater.tab_service import draft_changes
from app.services.repeater.views import draft_of, send_read, settings_of
from app.services.session_profile_service import EXPIRED_STATUSES, SessionProfileService
from app.services.upstream_tls_service import UpstreamTLSService


CANCELLED = 'Cancelled before the response was complete'



class ProfileMeta(NamedTuple):
    """
    The test identity a send uses: its id and the label its flows carry.
    """

    id:    int
    label: str

class RepeaterSendService(RepeaterAccess):
    """
    Send a tab, cancel a send.
    """

    def refuse(self, workspace: Workspace, request: OutgoingRequest, agent: bool) -> None:
        """
        Refuse a destination before anything is sent.

        Raises:
            ScopeViolationError: The destination or the Host header host
                is out of scope.
            PermissionDeniedError: An agent targets the workstation's own
                settings, retention or MCP endpoints.
        """

        if not workspace.scope.allows(request.url):
            raise ScopeViolationError(workspace.scope.refused_name(request.url), workspace.name)

        outside = next((host for host in request.named_hosts if not workspace.scope.covers_host(host)), None)

        if outside is not None:
            raise ScopeViolationError(outside, workspace.name)

        if agent:
            refuse_workstation_control(request.url, self.runtime.api_prefix)
            refuse_workstation_control(normalized(request.url), self.runtime.api_prefix)

    async def prepare(self, tab_id: int, payload: Optional[SendRequest]) -> RepeaterTab:
        """
        The tab to send, with draft changes from the request saved first.

        Raises:
            InvalidStateError: The tab is closed or already sending.
        """

        tab = await self.owned(tab_id)

        if tab.closed_at is not None:
            raise InvalidStateError('Reopen the tab to send it', details={'tab_id': tab.id})

        if self.runtime.sending(tab.id):
            raise InvalidStateError('This tab is already sending; wait for the response or cancel it', details={'tab_id': tab.id})

        changes = draft_changes(payload, payload.model_fields_set) if payload is not None else {}

        if changes:
            tab = await self.tabs.update(tab, changes)
            await self.commit()

        return tab

    async def profile(self, tab: RepeaterTab) -> Optional[Tuple[ProfileMeta, ProfileValues]]:
        """
        The test identity a tab sends as, or None; a profile deleted since
        it was chosen is simply not applied.
        """

        if tab.session_profile_id is None:
            return None

        service = SessionProfileService(self.session, self.bus, self.runtime.settings)

        try:
            row = await service.owned(tab.session_profile_id)

        except NotFoundError:
            return None

        return ProfileMeta(row.id, row.role or row.name), await service.values(row.id)

    async def send(self, tab_id: int, payload: Optional[SendRequest] = None) -> SendResult:
        """
        Send a tab's draft and record the send.

        Args:
            tab_id: Tab to send.
            payload: Draft changes to save before sending.

        Returns:
            The send, the recorded flow and the tab.

        Raises:
            InvalidStateError: The tab is closed or already sending.
            InvalidValueError: The draft is not a valid request.
            ScopeViolationError: The destination is out of scope.
            PermissionDeniedError: An agent targets the workstation.
            NotFoundError: The tab was deleted while sending.
            EngagementHaltedError: The emergency stop is on.
            EngagementRefusedError: The workspace's engagement rules refuse it.
        """

        refuse_if_halted(self.runtime.safety, 'repeater')

        tab = await self.prepare(tab_id, payload)
        workspace = await self.workspace.get()
        agent = in_agent_call()

        try:
            request = outgoing(draft_of(tab), bool(tab.update_content_length))
            parsed = httpx.URL(request.url)

        except (RequestError, httpx.InvalidURL) as error:
            raise InvalidValueError(f'The request cannot be sent: {error}', details={'tab_id': tab.id}) from error

        profile = await self.profile(tab)

        if profile is not None:
            request = replace(request, headers=apply_profile(request.headers, request.host, wire_target(request.url), profile[1]))

        async with scope_checked(self.runtime.engagement, workspace, 'repeater', request.url):
            self.refuse(workspace, request, agent)

            if await resolved_refusal(workspace.scope, request.host):
                raise ScopeViolationError(request.host, workspace.name)

        if self.runtime.engagement is not None:
            await self.runtime.engagement.authorize(workspace, 'repeater', request.url, count=1)

        call = ReplayCall(
            method           = request.method,
            url              = request.url,
            headers          = request.headers,
            wire             = wire_header_pairs(request.headers),
            body             = request.body,
            timeout          = int(tab.timeout),
            follow_redirects = bool(tab.follow_redirects),
            exact            = True,
            target           = request.target,
            version          = request.version,
            check            = Destinations(workspace.scope, agent, self.runtime.api_prefix).check,
        )

        revision = {'raw': tab.raw, 'scheme': tab.scheme, 'host': tab.host, 'port': tab.port, 'options': settings_of(tab)}
        body_limit = await CaptureService(self.session, self.bus).body_limit()
        policy = await UpstreamTLSService(self.session, self.bus).policy()
        exchange = start_exchange(call, parsed, body_limit)
        sending = (await self.summary(tab)).model_copy(update={'sending': True})

        started = time.monotonic()
        task = asyncio.ensure_future(perform(call, exchange, policy))

        self.runtime.claim(tab.id, task)

        try:
            await self.announce(EVENT, {'action': 'sending', 'tab': sending.model_dump(mode='json')})
            await asyncio.wait({task})

        finally:
            if not task.done():
                task.cancel()

            self.runtime.release(tab.id, task)

        cancelled = task.cancelled()

        if not cancelled:
            task.result()

        flow = None

        if not cancelled:
            flow = await ProxyFlowRepository(self.session).add(ProxyFlow(**flow_values(exchange, workspace.scope, FlowSource.REPLAY, label=profile[0].label if profile else None)))

        if not await self.tabs.count(RepeaterTab.id == tab.id):
            await self.commit()

            if flow is not None:
                await self.announce('proxy.flow', summary(flow).model_dump(mode='json'))

            raise NotFoundError('Repeater tab', tab.id)

        if cancelled:
            status, error, duration = SendStatus.CANCELLED, CANCELLED, int((time.monotonic() - started) * 1000)

        else:
            status = SendStatus.FAILED if exchange.error and not answered(exchange.error) else SendStatus.COMPLETED
            error, duration = exchange.error, int(exchange.duration_ms or 0)

            if profile is not None and exchange.status_code in EXPIRED_STATUSES:
                await SessionProfileService(self.session, self.bus, self.runtime.settings).mark(
                    profile[0].id, 'expired', f'A Repeater send to {request.host} answered {exchange.status_code}: sign in again and update the profile',
                )

        send = await self.sends.add(RepeaterSend(
            tab_id        = tab.id,
            flow_id       = flow.id if flow is not None else None,
            status        = status.value,
            actor         = current_actor().value,
            method        = request.method,
            url           = request.url,
            status_code   = None if cancelled else exchange.status_code,
            response_size = None if cancelled or exchange.status_code is None else exchange.response.size,
            duration_ms   = duration,
            error         = error,
            sent_at       = datetime.now(timezone.utc),
            **revision,
        ))

        await self.sends.prune(tab.id, MAX_SENDS_PER_TAB)
        await self.commit()
        await self.session.refresh(tab)

        if flow is not None:
            await self.announce('proxy.flow', summary(flow).model_dump(mode='json'))

        await self.sent(tab, send)

        return SendResult(send=send_read(send), flow=detail(flow) if flow is not None else None, tab=await self.summary(tab))

    async def cancel(self, tab_id: int) -> CancelResult:
        """
        Cancel a tab's send in flight; the send records `cancelled`.

        Returns:
            Whether a send was in flight.
        """

        tab = await self.owned(tab_id)

        return CancelResult(tab_id=tab.id, cancelled=self.runtime.cancel(tab.id))
