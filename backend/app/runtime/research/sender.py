"""
The one way a scan's research reaches its target.

Every request passes the same checks in the same order, whatever the
model says: the scan's bounds, never the workstation itself, the scan's
own limits, and the user's yes for a method that changes data. Then it
goes out as a replay, so the emergency stop, the engagement rules and the
request history hold as for any other. Redirects are followed when the
model asks, each hop scope-checked.
"""

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlencode, urlsplit

from app.core.pacing import Pace
from app.core.exceptions import PhantomError
from app.core.intruder.request import host_of
from app.core.redaction import redact_flow, redact_text
from app.core.redaction.patterns import is_sensitive_header
from app.core.redaction.text import MASK
from app.core.research.functions import SAFE_METHODS, Request
from app.core.research.proof import MAX_REGEX_BODY, Expect, failed_checks, passes
from app.core.research.rivals import Tried, may_follow, rivals
from app.core.research.weighing import REFUSED, Exchange, Proving, caveats, control_problem, idle_problem, sent_text, telling, timing_problem, unanswered
from app.core.scope import ScopePolicy, extract_host
from app.core.scope_resolve import resolved_refusal
from app.core.sessions.profile import JarCookie, ProfileValues, apply_profile, matching_cookies, parse_cookie_header
from app.core.sign_out import signs_out
from app.engines.http import address_key
from app.core.workstation import refuse_workstation_control
from app.core.redaction.restore import refuse_placeholders
from app.schemas.proxy import FlowDetail, ReplayRequest
from app.services.proxy_service import ProxyService
from app.services.session_profile_service import SessionProfileService


BODY_SHOWN = 6_000

REPEATS = 2

FAILING_CONTROLS = 3
"""
Controls sent on top when the request ends in a server error: one broken
server among several gives such an error to any request in its turn.
"""

OOB_WAIT = 6.0
"""
Seconds to wait for out-of-band callbacks after a proof request.
"""

OOB_QUIET = 1.0
"""
Seconds without a callback after which no more are expected.
"""

RESERVED = REPEATS * 2
"""
Requests kept back so that a proof can still be repeated at the end.
"""

FRAMING_HEADERS = frozenset({'content-length', 'transfer-encoding', 'connection'})

class Refused(ValueError):
    """
    A request that was not sent, in words for the model.
    """


@dataclass
class Site:
    """
    What a scan's research works on, set by the runner.

    Attributes:
        bounds: Hosts the scan may reach.
        gate: Waits while the scan is paused.
        pace: Waits for the scan's requests-a-second limit, if it has one.
        profile_id: The account the scan signs in with.
        headers: The user's extra headers.
        avoid: Addresses known to end the scan's session.
        agent: An agent started the scan, not the user.
        oob: Out-of-band callback store, when callbacks are available.
    """

    scan_id:    int
    target_id:  int
    url:        str
    bounds:     ScopePolicy
    gate:       Callable[[], Awaitable[Any]]
    profile_id: Optional[int] = None
    headers:    Dict[str, str] = field(default_factory=dict)
    avoid:      Set[str] = field(default_factory=set)
    timeout:    int = 15
    agent:      bool = False
    unattended: bool = False
    seen:       Optional[Callable[[FlowDetail], Awaitable[None]]] = None
    pace:       Optional[Pace] = None
    oob:        Any = None


def shown(flow: FlowDetail) -> Dict[str, Any]:
    """
    An answer as the model reads it: masked and cut. How many values
    Phantom hid is said, because a secret that leaks looks the same as one
    the application protects once it is masked.
    """

    record = redact_flow(flow)
    body = record.get('response_body') or {}
    text = body.get('content') or '' if body.get('encoding') == 'utf-8' else f'[{body.get("size", 0)} bytes that are not text]' if body else ''

    raw = flow.response_body.content if flow.response_body is not None and flow.response_body.encoding == 'utf-8' else ''
    hidden = max(0, text.count(MASK) - (raw or '').count(MASK))

    return {
        'flow_id':     flow.id,
        'status':      flow.status_code,
        'headers':     record.get('response_headers') or [],
        'body':        text[:BODY_SHOWN],
        'body_cut':    len(text) > BODY_SHOWN,
        'size':        body.get('size', 0),
        'length':      len(text) if body.get('encoding') == 'utf-8' else 0,
        'duration_ms': flow.duration_ms,
        'error':       record.get('error'),
        **({'hidden_by_phantom': f'{hidden} in the body: the target sent them in full'} if hidden else {}),
    }


class Sender:
    """
    Sends for one scan, and counts.

    Attributes:
        sent: Requests that went out.
        flows: Their ids in the history.
        silent: Those the application did not really answer.
        unsure: Those answered `401` although they were sent signed in,
            with the account: its session may be over.
        welcome: The newest request of each account that was let in.
        bound: Captured values the model may not read, and the host each
            came from: the only one it is sent to.
    """

    def __init__(self, runtime: Any, site: Site, limit: int):
        self.runtime = runtime
        self.site = site
        self.limit = limit
        self.sent = 0
        self.flows: Set[int] = set()
        self.silent: Set[int] = set()
        self.unsure: Dict[int, str] = {}
        self.welcome: Dict[str, int] = {}
        self.bound: Dict[str, str] = {}
        # Cookie jar per account: cookies the target set during research
        # are kept and sent back with the next request of the same account,
        # so the model does not have to read Set-Cookie and add a Cookie
        # header itself.
        self.cookie_jar: Dict[str, List[JarCookie]] = {}

    @property
    def left(self) -> int:
        """
        Requests left for tests.
        """

        return max(0, self.limit - RESERVED - self.sent)

    async def check(self, request: Request) -> str:
        """
        The address to send to.

        Raises:
            Refused: The request may not go out.
        """

        url = request.url
        parts = urlsplit(url)

        if parts.scheme not in ('http', 'https') or not extract_host(url):
            raise Refused('Give an absolute http or https URL')

        if not self.site.bounds.allows(url):
            raise Refused(f'{extract_host(url)} is outside this scan. Only {extract_host(self.site.url)} and hosts in its bounds can be tested.')

        if (signs_out(url) or address_key(url) in self.site.avoid) and self.signed_in(request.account):
            raise Refused('This address signs out and would end the session the scan works in. Send it as nobody, or leave it.')

        if self.bound:
            carried, host = sent_text(request), urlsplit(url).netloc.lower()

            if any(value in carried and host != home for value, home in self.bound.items()):
                raise Refused('A captured secret goes only to the host it came from')

        named = next((value for name, value in request.headers.items() if name.lower() == 'host'), None)

        if named is not None and not self.site.bounds.covers_host(host_of(named) or named):
            raise Refused(f'The Host header names {named}, which is outside this scan')

        try:
            refuse_workstation_control(url, self.runtime.settings.API_V1_PREFIX)

            if await resolved_refusal(self.site.bounds, extract_host(url)):
                raise Refused(f'{extract_host(url)} resolves to an excluded network')

            refuse_placeholders([('url', url), *request.headers.items()], request.body)

        except PhantomError as error:
            raise Refused(f'{error.message}. Masked values are never sent; choose an account instead.' if 'masked' in error.message else error.message) from error

        return url

    def capture(self, extractor: Any, flow: FlowDetail) -> Tuple[Optional[str], Optional[str]]:
        """
        What an extractor takes from an answer, and the same as the model
        may see it. A value that is masked for the model is bound to its
        host.
        """

        value = extracted(extractor, flow)

        if value is None:
            return None, None

        seen = readable(value, flow)

        if seen != value:
            self.bound[value] = urlsplit(flow.url).netloc.lower()

        return value, seen

    def says_nothing(self, flow_id: int) -> bool:
        """
        Whether an answer cannot disprove a claim: the application did not
        deal with the request, or it no longer knew the account and has not
        let it in since.
        """

        return flow_id in self.silent or (flow_id in self.unsure and self.welcome.get(self.unsure[flow_id], 0) < flow_id)

    def signed_in(self, account: str) -> bool:
        """
        Whether requests of an account carry a session.
        """

        if account == 'none':
            return False

        return account != 'scan' or self.site.profile_id is not None or any(is_sensitive_header(name) for name in self.site.headers)

    async def signed(self, request: Request, url: str) -> List[Tuple[str, str]]:
        """
        The headers as they go out: the user's extra ones and the chosen
        account's. A credential among the extra headers belongs to the
        scan's own identity, so nobody else sends it.
        """

        own = request.account == 'scan'
        extra = {name: value for name, value in self.site.headers.items() if own or not is_sensitive_header(name)}
        taken = {name.lower() for name in extra}
        headers = [(name, value) for name, value in request.headers.items() if name.lower() not in taken and name.lower() not in FRAMING_HEADERS] + list(extra.items())
        profile_id = self.site.profile_id if own else None if request.account == 'none' else int(request.account)

        if profile_id is None:
            return self._with_jar(headers, request.account, url)

        parts = urlsplit(url)

        return self._with_jar(apply_profile(headers, parts.hostname or '', parts.path or '/', await self.account(profile_id)), request.account, url)

    def _with_jar(self, headers: List[Tuple[str, str]], account: str, url: str) -> List[Tuple[str, str]]:
        """
        Merge the cookies the target set during research into the Cookie
        header, so the model does not have to manage cookies itself.
        """

        jar = self.cookie_jar.get(account)

        if not jar:
            return headers

        parts = urlsplit(url)
        host = parts.hostname or ''
        path = parts.path or '/'
        matched = matching_cookies(jar, host, path)

        if not matched:
            return headers

        names = {cookie.name for cookie in matched}
        existing: List[Tuple[str, str]] = []
        result: List[Tuple[str, str]] = []

        for name, value in headers:
            if name.lower() == 'cookie':
                existing.extend(parse_cookie_header(value))
            else:
                result.append((name, value))

        kept = [(name, value) for name, value in existing if name not in names]
        merged = kept + [(cookie.name, cookie.value) for cookie in matched]

        if merged:
            result.append(('Cookie', '; '.join(f'{name}={value}' for name, value in merged)))

        return result

    async def account(self, profile_id: int) -> ProfileValues:
        async with self.runtime.sessions() as session:
            try:
                return await SessionProfileService(session, self.runtime.bus, self.runtime.settings).values(profile_id)

            except PhantomError as error:
                raise Refused(f'Account {profile_id}: {error.message}') from error

    def _encoded(self, request: Request, headers: List[Tuple[str, str]]) -> Tuple[Optional[str], List[Tuple[str, str]]]:
        """
        The body and headers as they go out, with structured bodies
        serialized and their Content-Type set when the model did not.
        """

        if request.body is not None:
            return request.body, headers

        names = {name.lower(): index for index, (name, _value) in enumerate(headers)}

        def set_header(name: str, value: str) -> None:
            index = names.get(name.lower())

            if index is not None:
                headers[index] = (name, value)
            else:
                headers.append((name, value))
                names[name.lower()] = len(headers) - 1

        if request.body_json is not None:
            set_header('Content-Type', 'application/json')
            return json.dumps(request.body_json), headers

        if request.body_form is not None:
            set_header('Content-Type', 'application/x-www-form-urlencoded')
            return urlencode(request.body_form), headers

        return None, headers

    async def send(self, request: Request, reserve: bool = False) -> FlowDetail:
        """
        Send a checked request and record it.

        Raises:
            Refused: It may not go out.
        """

        url = await self.check(request)

        if self.site.pace is not None:
            await self.site.pace()

        await self.site.gate()

        if self.sent >= self.limit or (not reserve and not self.left):
            raise Refused(f'The scan used its {self.limit} research requests. Decide with what you have.')

        headers = await self.signed(request, url)
        self.sent += 1

        try:
            body, headers = self._encoded(request, headers)
            payload = ReplayRequest(method=request.method, url=url, headers=headers, body=body, timeout=self.site.timeout, follow_redirects=request.follow_redirects)

            async with self.runtime.sessions() as session:
                flow = await ProxyService(session, self.runtime.bus, self.runtime.safety, self.runtime.engagement).replay(payload)

        except PhantomError as error:
            self.sent -= 1

            raise Refused(error.message) from error

        self.flows.add(flow.id)

        if unanswered(flow):
            self.silent.add(flow.id)

        elif flow.status_code == 401 and self.signed_in(request.account):
            self.unsure[flow.id] = request.account

        elif flow.status_code < 400:
            self.welcome[request.account] = flow.id

        if self.site.seen is not None:
            await self.site.seen(flow)

        # Capture cookies the target set, so the next request of the same
        # account carries them without the model adding a Cookie header.
        self._capture_cookies(flow, request.account)

        return flow

    def _capture_cookies(self, flow: FlowDetail, account: str) -> None:
        """
        Parse Set-Cookie headers from the answer and store the cookies in
        the per-account jar, scoped by the request host and the cookie's
        path. A cookie is unique by (name, domain, path), as a browser
        keeps same-name cookies from different paths; a cookie that
        already exists for the same (name, domain, path) is replaced. A
        cookie the server deletes (Max-Age=0 or an Expires in the past)
        is removed from the jar — only the matching (name, domain, path),
        not every cookie of that name.
        """

        if not flow.response_headers:
            return

        parts = urlsplit(flow.url)
        host = parts.hostname or ''
        path = parts.path or '/'

        jar = self.cookie_jar.setdefault(account, [])

        for name, value in flow.response_headers:
            if name.lower() != 'set-cookie':
                continue

            cookie_name, cookie_value, cookie_path, max_age, expires = self._parse_set_cookie(value, path)

            if not cookie_name:
                continue

            # The server asked to delete the cookie: remove only the
            # matching (name, domain, path), not every cookie of that
            # name — a browser keeps same-name cookies from other paths.
            if max_age == 0 or (expires is not None and expires <= time.time()):
                jar[:] = [cookie for cookie in jar if not (cookie.name == cookie_name and cookie.domain == host and cookie.path == cookie_path)]

                continue

            jar[:] = [cookie for cookie in jar if not (cookie.name == cookie_name and cookie.domain == host and cookie.path == cookie_path)]
            jar.append(JarCookie(name=cookie_name, value=cookie_value, domain=host, path=cookie_path, host_only=True))

    @staticmethod
    def _parse_set_cookie(value: str, default_path: str) -> Tuple[str, str, str, int, Optional[float]]:
        """
        Parse a Set-Cookie header into (name, value, path, max_age, expires).

        max_age is -1 when not set, 0 when the server deletes the cookie.
        expires is the absolute time (seconds since epoch) when not set
        is None.
        """

        parts = value.split(';')
        first = parts[0].strip() if parts else ''
        name, sep, rest = first.partition('=')

        if not name:
            return '', '', default_path, -1, None

        cookie_value = rest if sep else ''
        cookie_path = default_path
        max_age = -1
        expires: Optional[float] = None

        for attr in parts[1:]:
            attr = attr.strip()

            if attr.lower().startswith('path='):
                cookie_path = attr[5:] or '/'

            elif attr.lower().startswith('max-age='):
                try:
                    max_age = int(attr[8:])
                except ValueError:
                    pass

            elif attr.lower().startswith('expires='):
                try:
                    from email.utils import parsedate_to_datetime

                    dt = parsedate_to_datetime(attr[8:])
                    expires = dt.timestamp() if dt else None
                except (ValueError, TypeError, OSError):
                    pass

        return name.strip(), cookie_value, cookie_path, max_age, expires

    async def prove(self, request: Request, control: Request, expect: List[Expect], steps: Optional[List[Any]] = None) -> Proving:
        """
        Repeat a proof and its control, in the order request, control,
        control, request. A limit that is reached, a cache that warms up,
        a slowdown and two servers taking turns all change answers with
        time alone; in this order none of them can favour the request
        both times. It ends at the first answer that settles it.

        With steps, the chain runs before each of the four, extractors
        capturing values the next step uses as {{name}}.

        Raises:
            Refused: One of them may not go out, or too few are left.
            ValueError: A placeholder has no value.
        """

        needed = (len(steps or []) + 1) * REPEATS * 2

        if self.sent + needed > self.limit:
            raise Refused(f'This proof takes {needed} requests and the scan has {max(0, self.limit - self.sent)} left. Shorten its steps, or decide with what you have.')

        tokens = {check.callback for check in expect if check.type == 'callback'}
        first = await self._exchange(request, steps, tokens)

        if not await passes(expect, first.flow, first):
            return Proving((first,), (), f'The request did not pass its checks: {"; ".join(await failed_checks(expect, first.flow, first))}')

        controls: Tuple[Exchange, ...] = ()

        for _ in range(REPEATS):
            other = await self._exchange(control, steps, tokens)
            controls += (other,)
            problem = await control_problem(expect, first, other)

            if problem is not None:
                return Proving((first,), controls, problem)

        again = await self._exchange(request, steps, tokens)
        repeats = (first, again)

        if not await passes(expect, again.flow, again):
            return Proving(repeats, controls, f'The request passed its checks once and not when it was repeated: {"; ".join(await failed_checks(expect, again.flow, again))}. Something other than the request decides the answer')

        checks = await telling(expect, controls)
        problem = timing_problem(checks, repeats, controls) or idle_problem(checks, first, controls)

        # The user allowed the control twice where it changes data.
        repeatable = not changes_data(control, *(step.request for step in steps or []))

        if problem is None and repeatable and (first.flow.status_code or 0) >= 500:
            for _ in range(FAILING_CONTROLS):
                if self.sent + len(steps or []) >= self.limit:
                    break

                other = await self._exchange(control, steps, tokens)
                controls += (other,)
                problem = problem or await control_problem(expect, first, other)

        tried: Tuple[Tried, ...] = ()

        if problem is None:
            tried = await self._rivals(repeats, controls[0], expect, steps, tokens)
            problem = next((item.rival.means for item in tried if item.held and item.rival.ends), None)

        return Proving(repeats, controls, problem, caveats(request, control, checks, repeats, controls, tried), tried)

    async def _rivals(self, repeats: Sequence[Exchange], control: Exchange, expect: List[Expect], steps: Optional[List[Any]], tokens: Set[str]) -> Tuple[Tried, ...]:
        """
        Put the ordinary explanations of a proof to the test, one request
        each, until one of them ends it.
        """

        first = repeats[0]

        if not may_follow(first.request, steps or []):
            return ()

        tried: Tuple[Tried, ...] = ()

        for rival in rivals(first.request, control.request, expect, first.flow.status_code):
            if self.sent >= self.limit:
                break

            # A scan that signs in with no account already sends as nobody.
            if rival.request.account != first.request.account and not self.signed_in(first.request.account):
                continue

            try:
                exchange = await self._exchange(rival.request, None, tokens)

            except (Refused, ValueError):
                continue

            passed = await passes(expect, exchange.flow, exchange)
            silent = unanswered(exchange.flow) or (rival.filtered and exchange.flow.status_code in REFUSED)
            tried += (Tried(rival, exchange, passed, None if silent else passed is rival.holds_if),)

            if tried[-1].held and rival.ends:
                break

        return tried

    async def _exchange(self, final: Request, steps: Optional[List[Any]], tokens: Set[str]) -> Exchange:
        """
        One request of a proof: its steps, the request, and the callbacks
        that follow it.
        """

        variables: Dict[str, str] = {}
        setup: List[Request] = []
        answers: List[FlowDetail] = []

        for step in steps or []:
            setup.append(self._substitute_step(step.request, variables))
            answer = await self.send(setup[-1], reserve=True)
            answers.append(answer)

            for extractor in step.extractors:
                value, _seen = self.capture(extractor, answer)

                if value is not None:
                    variables[extractor.name] = value

        filled = self._substitute_step(final, variables)
        before = self._callbacks(tokens)
        flow = await self.send(filled, reserve=True)

        return Exchange(filled, flow, tuple(answers), tuple(setup), await self._listen(before))

    def _callbacks(self, tokens: Set[str]) -> Dict[str, int]:
        oob = self.runtime.oob

        return {token: len(oob.interactions(token)) for token in tokens} if oob is not None else {}

    async def _listen(self, before: Dict[str, int]) -> Dict[str, int]:
        """
        The callbacks that arrive now, by token. After the first it goes
        on listening until it is quiet, so that a target that calls twice
        is not heard again in the next request's turn.
        """

        if not before:
            return {}

        await asyncio.gather(*(self.runtime.oob.wait(token, OOB_WAIT, after=count) for token, count in before.items()))
        latest = self._callbacks(set(before))
        until = time.monotonic() + OOB_WAIT

        while latest != before and time.monotonic() < until:
            await asyncio.sleep(OOB_QUIET)
            now = self._callbacks(set(before))

            if now == latest:
                break

            latest = now

        return {token: latest[token] - count for token, count in before.items()}

    @staticmethod
    def _substitute_step(request: Request, variables: Dict[str, str]) -> Request:
        """
        Replace {{name}} in the request with captured values.

        Raises:
            ValueError: A {{name}} is in the request but no extractor
                captured it. Sending the literal would draw a 400 or a
                wrong answer, so the caller gets a clear error instead —
                mirroring the fix in work.py _substituted.
        """

        import re as _re

        pattern = _re.compile(r'\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}')

        missing: List[str] = []

        def replace_in(value: Any) -> Any:
            if isinstance(value, str):
                def sub(match: Any) -> str:
                    name = match.group(1)

                    if name in variables:
                        return variables[name]

                    missing.append(name)

                    return match.group(0)

                return pattern.sub(sub, value)

            if isinstance(value, dict):
                return {replace_in(k): replace_in(v) for k, v in value.items()}

            if isinstance(value, list):
                return [replace_in(item) for item in value]

            return value

        substituted = request.model_copy(update={
            'url':      replace_in(request.url),
            'headers':  {replace_in(k): replace_in(v) for k, v in request.headers.items()},
            'body':     replace_in(request.body) if request.body is not None else None,
            'body_json': replace_in(request.body_json) if request.body_json is not None else None,
            'body_form': replace_in(request.body_form) if request.body_form is not None else None,
        })

        if missing:
            unique = sorted(set(missing))
            raise ValueError(f'{{{unique[0]}}} is not set. The extractor on an earlier step did not capture it, or remove the placeholder.' if len(unique) == 1 else f'{{{", ".join(unique)}}} are not set. The extractors on earlier steps did not capture them, or remove the placeholders.')

        return substituted


def extracted(extractor: Any, flow: FlowDetail) -> Optional[str]:
    """
    Run one extractor on one answer. It reads the answer as it came, not
    as the model is shown it: a session token is masked there, and a long
    page is cut.
    """

    body = flow.response_body.content if flow.response_body is not None and flow.response_body.encoding == 'utf-8' else ''

    if extractor.type == 'regex':
        for pattern in extractor.regex:
            match = re.search(pattern, body[:MAX_REGEX_BODY], re.MULTILINE)

            if match:
                return match.group(1) if match.groups() else match.group(0)

        return None

    if extractor.type == 'header':
        return next((value for name, value in flow.response_headers if name.lower() == extractor.header.lower()), None)

    try:
        data = json.loads(body) if body else {}

    except ValueError:
        return None

    for path in extractor.json_path:
        current: Any = data

        for part in path.split('.'):
            current = current.get(part) if isinstance(current, dict) else None

        if current is not None:
            return str(current)

    return None


def readable(value: str, flow: FlowDetail) -> str:
    """
    A captured value for the model: itself when the masked answer still
    shows it, and only the fact that there is one otherwise.
    """

    record = redact_flow(flow)
    texts = [(record.get('response_body') or {}).get('content') or '', *(text for _name, text in record.get('response_headers') or [])]

    return value if value in json.dumps(texts, ensure_ascii=False) or any(value in text for text in texts) else '(captured and masked; use it by its name)'


def changes_data(*requests: Request) -> bool:
    return any(request.method not in SAFE_METHODS for request in requests)


def described(request: Request) -> str:
    """
    A request in a line, for the user and the log.
    """

    who = '' if request.account == 'scan' else ' as nobody' if request.account == 'none' else f' as account {request.account}'

    return redact_text(f'{request.method} {request.url}{who}')
