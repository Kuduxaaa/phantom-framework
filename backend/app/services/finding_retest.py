"""
Re-testing a finding: its recorded request is sent again and the answer is
compared with what was recorded (`docs/guides/findings.md`).

The request is a match of the signature, one with a proof when there is any, with the headers and
body it went out with when the history still has it, or else the first
request linked to the finding. It is sent by the replay service, so the
scope, active testing, budget and halt rules hold and the exchange is in
the history. The outcome says only what was seen; the status of the
finding is left to the user.
"""

from typing import Any, Dict, List, Literal, Optional, Tuple
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel
from sqlalchemy import select

from app.core.agents.context import in_agent_call
from app.core.exceptions import InvalidValueError
from app.models import FindingEvent, ProxyFlow
from app.runtime.flows import detail
from app.schemas.proxy import FlowDetail, ReplayRequest
from app.services.finding_requests import FindingRequestService
from app.services.proxy_service import ProxyService


MAX_CANDIDATES = 200


class RetestResult(BaseModel):
    """
    `same`: what was recorded came back. `changed`: it did not. `unclear`:
    nothing recorded to compare with. `failed`: no answer.
    """

    outcome:     Literal['same', 'changed', 'unclear', 'failed']
    message:     str
    flow_id:     int
    status_code: Optional[int] = None


def text_of(flow: FlowDetail) -> str:
    """
    The decoded response body, empty when it is not text.
    """

    body = flow.response_body

    return body.content if body is not None and body.encoding == 'utf-8' else ''


def shows(flow: FlowDetail, proof: str) -> bool:
    """
    Whether an answer holds a recorded proof: an excerpt of the body, or
    whole header lines.
    """

    if proof in text_of(flow):
        return True

    headers = {f'{name}: {value}'.lower() for name, value in flow.response_headers}

    return all(line.strip().lower() in headers for line in proof.splitlines())


def proof_of(match: Optional[Dict[str, Any]]) -> str:
    return str((match or {}).get('reflection') or '').strip('…').strip()


def compared(match: Optional[Dict[str, Any]], before: Optional[FlowDetail], after: FlowDetail) -> Tuple[str, str]:
    """
    The outcome of a retest and the sentence that explains it.
    """

    if after.error or after.status_code is None:
        return 'failed', f'No answer: {after.error or "the connection closed"}'

    proof = proof_of(match)

    if proof:
        if shows(after, proof):
            return 'same', f'Still there: the recorded proof came back (HTTP {after.status_code})'

        return 'changed', f'The recorded proof did not come back (HTTP {after.status_code}). Compare the two answers before you close it'

    if before is None or before.status_code is None:
        return 'unclear', f'Answered HTTP {after.status_code}; no recorded answer to compare it with'

    if before.status_code == after.status_code and text_of(before) == text_of(after):
        return 'same', f'The answer is the same as recorded (HTTP {after.status_code})'

    return 'changed', f'The answer differs from the recorded one (HTTP {before.status_code} before, {after.status_code} now)'


class FindingRetestService(FindingRequestService):
    """
    Sends a finding's request again.
    """

    async def retest(self, finding_id: int, proxy: ProxyService) -> RetestResult:
        """
        Send the finding's request and record the outcome in its history.

        Raises:
            NotFoundError: The finding is not in the workspace.
            InvalidValueError: No request to send, or its body is binary.
        """

        finding = await self.get(finding_id)
        evidence = self.serialize(finding).evidence or {}
        matches: List[Dict[str, Any]] = evidence.get('matches') or [] if isinstance(evidence, dict) else []
        sent = [entry for entry in matches if entry.get('url')]
        match = next((entry for entry in sent if entry.get('reflection')), sent[0] if sent else None)
        before = await self.recorded(finding.id, match)

        if before is None and (match is None or str(match.get('method') or 'GET').upper() != 'GET'):
            raise InvalidValueError('This finding has no recorded request. Link one from History, or scan the target again')

        after = await proxy.replay(self.request(match, before))
        outcome, message = compared(match, before, after)

        self.session.add(FindingEvent(finding_id=finding_id, field='retest', before=None, after=message[:500], actor='agent' if in_agent_call() else 'user'))
        await self.commit()
        await self.changed(finding_id)

        return RetestResult(outcome=outcome, message=message, flow_id=after.id, status_code=after.status_code)

    async def recorded(self, finding_id: int, match: Optional[Dict[str, Any]]) -> Optional[FlowDetail]:
        """
        The stored exchange of the match, or of the first linked request
        when no signature matched. Of several with the same address and
        status, the one that shows the proof.
        """

        if match is None:
            linked = await self.ids(finding_id)

            return detail(await self.flow(linked[0])) if linked else None

        url = str(match['url'])
        parts = urlsplit(url)
        rows = (await self.session.execute(
            select(ProxyFlow)
            .where(ProxyFlow.method == str(match.get('method') or 'GET').upper(), ProxyFlow.host == parts.hostname, ProxyFlow.path == (parts.path or '/'), ProxyFlow.status_code == match.get('status_code'))
            .order_by(ProxyFlow.id.desc())
            .limit(MAX_CANDIDATES)
        )).scalars()
        found = [detail(row) for row in rows if unquote(row.url) == unquote(url)]
        proof = proof_of(match)

        return next((flow for flow in found if proof and shows(flow, proof)), found[0] if found else None)

    @staticmethod
    def request(match: Optional[Dict[str, Any]], before: Optional[FlowDetail]) -> ReplayRequest:
        """
        The request to send, as it was recorded.
        """

        if before is None:
            return ReplayRequest(method='GET', url=str((match or {})['url']), headers=list(((match or {}).get('headers') or {}).items()))

        body = before.request_body

        if body is not None and (body.encoding != 'utf-8' or body.decoded or body.truncated):
            raise InvalidValueError('The recorded body is binary, encoded or cut short; send it from Repeater')

        return ReplayRequest(method=before.method, url=before.url, headers=before.request_headers, body=body.content if body is not None else None)
