"""
Sending one request of an access check as one account.

A send goes through the same path as the replay tool
(`app.services.proxy_service.ProxyService.replay`): the workspace scope, the
upstream TLS policy, the engagement rules and the emergency stop all
apply, the request is recorded in history with the account's label, and a
refusal (out of scope, the rules, the stop) raises instead of being
sent. An agent's check is also kept off the workstation's own control
plane, exactly like an agent's replay. The stored flow is then read back
as the raw answer the check compares.
"""


from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.pacing import Pace
from app.core.access.content import Answer
from app.core.access.credentials import sendable, without_credentials
from app.core.access.selection import SIGNED_OUT_LABEL
from app.core.exceptions import EngagementRefusedError, PermissionDeniedError, ScopeViolationError
from app.core.redaction import is_sensitive_header
from app.runtime.safety import EngagementHaltedError
from app.core.sessions.profile import ProfileValues, apply_profile
from app.models import ProxyFlow
from app.core.workstation import refuse_workstation_control
from app.runtime.intruder.checks import normalized
from app.schemas.proxy import ReplayRequest
from app.services.proxy_service import ProxyService


LOGIN_HEADERS = frozenset({'authorization', 'proxy-authorization', 'cookie'})
"""
Headers that are always somebody's login, whatever a scan is told to send.
"""

SENT_LABEL = {'signed_out': SIGNED_OUT_LABEL}


class Halted(Exception):
    """
    Raised when the emergency stop or the engagement rules end the check.
    """


class Sender:
    """
    Sends one request as one account and reads the answer back.

    Attributes:
        api_prefix: REST prefix, for the agent control-plane guard.
        gateway: Lower-case names of headers the scan adds to every
            request that look like a login without being one for certain.
    """

    def __init__(self, session_factory, bus, safety, engagement, api_prefix: str, agent: bool, extra_headers: List[str], pace: Optional[Pace] = None, gateway: Iterable[str] = ()):
        self._session_factory = session_factory
        self._bus = bus
        self._safety = safety
        self._engagement = engagement
        self._api_prefix = api_prefix
        self._agent = agent
        self._pace = pace
        self._extra = [name.lower() for name in extra_headers]
        self.gateway = frozenset(name.lower() for name in gateway if is_sensitive_header(name)) - LOGIN_HEADERS - frozenset(self._extra)

    def request_for(self, flow: ProxyFlow, label: str, values: Optional[ProfileValues], through: bool = False) -> Tuple[str, str, List[Tuple[str, str]], Optional[str]]:
        """
        The method, url, headers and body to send a captured request as
        one account: its sign-in taken out and the account's put in.
        `through` leaves the gateway's headers in.
        """

        headers = sendable([tuple(pair) for pair in flow.request_headers or []])
        passing = [pair for pair in headers if through and pair[0].lower() in self.gateway]
        headers = without_credentials(headers, self._extra) + passing
        path = urlsplit(flow.url).path or '/'
        headers = apply_profile(headers, flow.host, path, values)
        body = flow.request_body

        return flow.method, flow.url, headers, body.decode('utf-8', 'replace') if body else None

    async def send(self, flow: ProxyFlow, label: str, values: Optional[ProfileValues], through: bool = False) -> Tuple[Optional[int], Answer]:
        """
        Send a captured request as one account.

        Returns:
            (recorded flow id, answer); a refusal that is not the stop is
            returned as an answer with an error and no status.

        Raises:
            Halted: The emergency stop or the engagement rules ended it.
        """

        method, url, headers, body = self.request_for(flow, label, values, through)

        if self._agent:
            try:
                refuse_workstation_control(url, self._api_prefix)
                refuse_workstation_control(normalized(url), self._api_prefix)

            except (PermissionDeniedError, ValueError) as error:
                return None, Answer(status=None, error=getattr(error, 'message', str(error)))

        if self._pace is not None:
            await self._pace()

        async with self._session_factory() as session:
            service = ProxyService(session, self._bus, self._safety, self._engagement)

            try:
                detail = await service.replay(ReplayRequest(method=method, url=url, headers=headers, body=body, timeout=30))

            except (EngagementHaltedError, EngagementRefusedError) as error:
                raise Halted(getattr(error, 'message', str(error))) from error

            except ScopeViolationError as error:
                return None, Answer(status=None, error=getattr(error, 'message', str(error)))

            except Exception as error:
                return None, Answer(status=None, error=f'{error.__class__.__name__}: {error}')

            flow_row = await session.get(ProxyFlow, detail.id)
            answer = Answer(
                status    = flow_row.status_code,
                headers   = [tuple(pair) for pair in flow_row.response_headers or []],
                body      = flow_row.response_body or b'',
                size      = flow_row.response_size or 0,
                truncated = bool(flow_row.response_truncated),
                error     = flow_row.error,
            )
            await _label(session, detail.id, label)

            return detail.id, answer


async def _label(session, flow_id: int, label: str) -> None:
    """
    Mark a recorded flow with the account it was sent as, like a Repeater
    send labelled with its test account.
    """

    flow = await session.get(ProxyFlow, flow_id)

    if flow is not None:
        flow.session_label = (SENT_LABEL.get(label, label) or '')[:64] or None
        await session.commit()
