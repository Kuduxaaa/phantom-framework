"""
Observations: what the recorded requests of a workspace already show
(`docs/guides/observations.md`). Nothing is sent. The newest requests in
scope are read, grouped by host and kind, and the user or an agent records
what matters as a finding.
"""

import asyncio
import json

from collections import OrderedDict
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from sqlalchemy import select

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import NotFoundError
from app.core.findings.remediation import CLOSED
from app.core.passive.checks import KINDS, Exchange, observe
from app.core.passive.tokens import masked, parsed, signing_secret, tokens_in
from app.core.proxy.content import decode_content, is_textual, media_type
from app.models import Finding, FindingStatus, FlowSource, ProxyFlow, Target
from app.schemas.finding import FindingCreate, FindingUpdate
from app.schemas.observation import ObservationExample, ObservationFinding, ObservationPick, ObservationRead, ObservationsRead, TokenCheck, TokenChecks, TokenRead
from app.schemas.target import TargetCreate
from app.services.base import BaseService
from app.services.finding_requests import FindingRequestService
from app.services.finding_service import FindingService
from app.services.target_service import TargetService


READ = 1500

BATCH = 100

BODY = 400_000

EXAMPLES = 5

CACHE = 400

SUSPECTED = frozenset({'serialized', 'token-none', 'cors'})

ALONE = frozenset(kind for kind, item in KINDS.items() if item.cwe and [other.cwe for other in KINDS.values()].count(item.cwe) == 1)

ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}

_seen: 'OrderedDict[Tuple[int, int], Dict[int, Any]]' = OrderedDict()


@lru_cache(maxsize=1)
def known_secrets() -> List[str]:
    path = Path(__file__).resolve().parent.parent / 'payloads' / 'builtin' / 'jwt-secrets.json'

    return list(json.loads(path.read_text(encoding='utf-8'))['values'])


def text_of(data: Optional[bytes], headers: List[Any], mime: Optional[str]) -> str:
    """
    A body as text, empty when it is binary.
    """

    if not data or not is_textual(mime):
        return ''

    encoding = next((value for name, value in headers or [] if name.lower() == 'content-encoding'), None)

    return decode_content(data, encoding, BODY).data[:BODY].decode('utf-8', 'replace')


def read_flow(record: Dict[str, Any]) -> Tuple[List[Tuple[str, str]], bool]:
    """
    What one recorded exchange shows, and whether it carries a token.
    """

    mime = media_type(next((value for name, value in record['response'] if name.lower() == 'content-type'), None)) or ''
    item = Exchange(record['url'], record['status'], record['request'], record['response'], text_of(record['body'], record['response'], mime), mime)
    carried = '\n'.join(value for name, value in record['request'] if name.lower() in ('cookie', 'authorization'))

    return observe(item), bool(tokens_in(carried))


class ObservationService(BaseService):
    """
    Observation use cases shared by REST and MCP.
    """

    async def list(self) -> ObservationsRead:
        """
        What the newest requests in scope show, worst first. A scan's own
        requests only fill the room the others leave, so a large scan
        does not push the user's browsing out.
        """

        require(Resource.HTTP_EVIDENCE, Action.READ)

        groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
        tokens: List[int] = []
        read = 0

        async def newest(condition: Any, limit: int) -> List[int]:
            return list((await self.session.execute(
                select(ProxyFlow.id).where(ProxyFlow.in_scope.is_(True), ProxyFlow.status_code.is_not(None), condition).order_by(ProxyFlow.id.desc()).limit(limit)
            )).scalars())

        ids = await newest(ProxyFlow.source != FlowSource.SCAN, READ)
        ids += await newest(ProxyFlow.source == FlowSource.SCAN, READ - len(ids))

        for start in range(0, len(ids), BATCH):
            for flow_id, (host, path, seen, token) in (await self._batch(ids[start:start + BATCH])).items():
                read += 1

                if token and len(tokens) < 20:
                    tokens.append(flow_id)

                for kind, evidence in seen:
                    group = groups.setdefault((host, kind), {'count': 0, 'examples': [], 'known': set()})
                    group['count'] += 1

                    if (path, evidence) not in group['known'] and len(group['examples']) < EXAMPLES:
                        group['known'].add((path, evidence))
                        group['examples'].append(ObservationExample(flow_id=flow_id, path=path, evidence=evidence))

        recorded = await self._recorded()
        items = [
            ObservationRead(
                kind=kind, host=host, title=KINDS[kind].title, severity=KINDS[kind].severity, cwe=KINDS[kind].cwe, text=KINDS[kind].text, fix=KINDS[kind].fix,
                count=group['count'], examples=group['examples'], finding_id=recorded.get((title_of(kind, host)).lower()) or recorded.get((host.lower(), KINDS[kind].cwe) if kind in ALONE else None),
            )
            for (host, kind), group in groups.items()
        ]
        items.sort(key=lambda item: (ORDER[KINDS[item.kind].severity], item.host, item.title))

        return ObservationsRead(read=read, items=items, tokens=tokens)

    async def _batch(self, ids: List[int]) -> Dict[int, Any]:
        """
        The results of a page of requests, kept for the next look: a
        recorded request never changes.
        """

        key = (hash(tuple(ids)),)
        known = _seen.get(key)

        if known is not None:
            _seen.move_to_end(key)

            return known

        rows = [
            {
                'id': flow.id, 'url': flow.url, 'status': flow.status_code or 0, 'request': [tuple(pair) for pair in flow.request_headers or []],
                'response': [tuple(pair) for pair in flow.response_headers or []], 'body': flow.response_body,
            }
            for flow in (await self.session.execute(select(ProxyFlow).where(ProxyFlow.id.in_(ids)).order_by(ProxyFlow.id.desc()))).scalars()
        ]

        def work() -> Dict[int, Any]:
            result = {}

            for row in rows:
                parts = urlsplit(row['url'])
                seen, token = read_flow(row)
                result[row['id']] = (parts.netloc, parts.path or '/', seen, token)

            return result

        result = await asyncio.to_thread(work)
        _seen[key] = result

        while len(_seen) > CACHE:
            _seen.popitem(last=False)

        return result

    async def _recorded(self) -> Dict[Any, int]:
        """
        The workspace's open findings by title, and by the host and
        weakness they name, whatever a scan or the user called them.
        """

        rows = await self.session.execute(select(Finding.id, Finding.title, Finding.status, Finding.cwe_id, Finding.affected_url).join(Target, Target.id == Finding.target_id))
        found: Dict[Any, int] = {}

        for finding_id, title, status, cwe, address in rows:
            if status in CLOSED:
                continue

            found[title.lower()] = finding_id

            if cwe and address:
                found.setdefault((urlsplit(address).netloc.lower(), cwe.upper()), finding_id)

        return found

    async def record(self, payload: ObservationPick) -> ObservationFinding:
        """
        Record an observation as a finding with its requests, or return
        the open finding that says the same.

        Raises:
            NotFoundError: The recorded traffic does not show it (any more).
        """

        require(Resource.FINDINGS, Action.CREATE)

        item = next((item for item in (await self.list()).items if item.kind == payload.kind and item.host == payload.host), None)

        if item is None:
            raise NotFoundError('Observation', f'{payload.kind} on {payload.host}')

        title = title_of(item.kind, item.host)

        if item.finding_id is not None:
            return ObservationFinding(finding_id=item.finding_id, title=title)

        host = urlsplit(f'//{item.host}').hostname or item.host
        targets = TargetService(self.session, self.bus)
        target = await targets.targets.find_by_identifier(host)
        target_id = target.id if target is not None else (await targets.create(TargetCreate(identifier=host))).id
        flow = await self.session.get(ProxyFlow, item.examples[0].flow_id)
        lines = '\n'.join(f'- {example.path}: {example.evidence}' for example in item.examples)
        findings = FindingService(self.session, self.bus)

        created = await findings.create(FindingCreate(
            target_id=target_id, title=title, severity=item.severity, affected_url=flow.url, description=f'{item.text}\n\nSeen in {item.count} recorded {"request" if item.count == 1 else "requests"}:\n{lines}',
            remediation=item.fix, cwe_id=item.cwe, confidence='tentative' if item.kind in SUSPECTED else 'firm',
        ))

        if item.kind in SUSPECTED:
            await findings.update(created.id, FindingUpdate(status=FindingStatus.SUSPECTED))

        links = FindingRequestService(self.session, self.bus)

        for example in item.examples:
            await links.link(created.id, example.flow_id, example.evidence[:200])

        return ObservationFinding(finding_id=created.id, title=created.title)

    async def tokens(self, payload: TokenCheck) -> TokenChecks:
        """
        Read tokens and try well-known signing secrets on them, here and
        without sending anything.
        """

        require(Resource.HTTP_EVIDENCE, Action.READ)

        if payload.token is not None:
            found = tokens_in(payload.token)

        else:
            flow = await self.session.get(ProxyFlow, payload.flow_id)

            if flow is None:
                raise NotFoundError('Request', payload.flow_id)

            texts = [flow.url, *(value for _name, value in [*(flow.request_headers or []), *(flow.response_headers or [])])]
            headers = flow.response_headers or []
            texts.append(text_of(flow.response_body, headers, media_type(next((value for name, value in headers if name.lower() == 'content-type'), None))))
            found = tokens_in('\n'.join(texts))

        secrets = known_secrets()

        return TokenChecks(tried=len(secrets) + 1, tokens=[token_read(token, signing_secret(token, secrets)) for token in found])


def title_of(kind: str, host: str) -> str:
    return f'{KINDS[kind].title} ({host})'


def token_read(token: str, secret: Optional[str]) -> TokenRead:
    header, claims = parsed(token)
    algorithm = str(header.get('alg'))[:20]
    problems = []
    expires = claims.get('exp')
    moment = datetime.fromtimestamp(expires, timezone.utc) if isinstance(expires, (int, float)) and 0 < expires < 4e10 else None

    if algorithm.lower() == 'none':
        problems.append('It has no signature, so anyone can write one')

    if secret is not None:
        problems.append('It is signed with a well-known secret, so anyone can sign their own')

    if moment is None:
        problems.append('It never expires')

    elif isinstance(claims.get('iat'), (int, float)) and expires - claims['iat'] > 30 * 86400:
        problems.append(f'It stays valid for {int((expires - claims["iat"]) // 86400)} days')

    return TokenRead(algorithm=algorithm, claims=[str(name)[:60] for name in list(claims)[:30]], expires_at=moment.isoformat() if moment else None, weak_secret=masked(secret) if secret is not None else None, problems=problems)
