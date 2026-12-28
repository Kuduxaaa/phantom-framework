"""
The scanner's own reflected-input check: a benign marker is placed in each
parameter the crawl found, and the answer is read to see whether it comes
back as code or markup. Encoded, inert or absent reflections are not
reported, and each parameter is probed once.
"""

from html import escape

from app.core.scanners.reflection import marker, probe_points, verdict


HTML = {'Content-Type': 'text/html'}


def answer(url: str, body: str, headers: dict = HTML) -> dict:
    return {'url': url, 'headers': headers, 'body': body}


def test_the_marker_is_unique_and_benign() -> None:
    one, two = marker(), marker()

    assert one != two
    assert '<' in one and '"' in one and "'" in one
    assert 'script' not in one.lower() and 'onerror' not in one.lower() and 'javascript' not in one.lower()


def test_each_found_parameter_is_probed_once() -> None:
    points = probe_points(
        ['/search?q={{payload}}', '/search?q={{payload}}', '/item?id={{payload}}'],
        [{'method': 'POST', 'path': '/login', 'inputs': ['user', 'pass']}, {'method': 'GET', 'path': '/f', 'inputs': ['term']}],
        'http://shop.test',
        'PROBE',
    )
    where = {(point['method'], point['parameter']) for point in points}

    assert where == {('GET', 'q'), ('GET', 'id'), ('POST', 'user'), ('POST', 'pass'), ('GET', 'term')}
    assert all(point['url'].startswith('http://shop.test/') for point in points)

    login = next(point for point in points if point['parameter'] == 'user')

    assert login['body'] == 'user=PROBE&pass=test' and login['url'] == 'http://shop.test/login'


def test_a_raw_reflection_is_a_finding() -> None:
    probe = marker()
    point = {'method': 'GET', 'url': f'http://shop.test/s?q={probe}', 'body': None, 'parameter': 'q'}
    result, meaning = verdict(point, answer(point['url'], f'<p>Results for {probe}</p>'), probe)

    assert result == 'markup' and 'unencoded' in meaning


def test_an_encoded_reflection_is_not() -> None:
    probe = marker()
    point = {'method': 'GET', 'url': f'http://shop.test/s?q={probe}', 'body': None, 'parameter': 'q'}

    assert verdict(point, answer(point['url'], f'<p>Results for {escape(probe)}</p>'), probe) is None
    assert verdict(point, answer(point['url'], '<p>no echo</p>'), probe) is None


def test_a_reflection_in_running_code_is_graver() -> None:
    probe = marker()
    point = {'method': 'GET', 'url': f'http://shop.test/s?cb={probe}', 'body': None, 'parameter': 'cb'}
    result, _ = verdict(point, answer(point['url'], f'<script>var cb = "{probe}";</script>'), probe)

    assert result == 'runs'


def test_a_quote_breakout_survives_angle_only_encoding() -> None:
    probe = marker()
    point = {'method': 'GET', 'url': f'http://shop.test/s?q={probe}', 'body': None, 'parameter': 'q'}
    token = probe.split('"', 1)[0]

    # The application escapes < and > but leaves the quotes raw, in an
    # attribute: the raw " still breaks out of it, so this is live XSS.
    attribute = f'<input type="text" value="{token}"\'&lt;x{token}&gt;">'
    assert verdict(point, answer(point['url'], attribute), probe) is not None

    # The symmetric gap: quotes escaped, angle brackets raw, so <x…> is a
    # real tag.
    tag = f'<p>{token}&quot;&#39;<x{token}></p>'
    assert verdict(point, answer(point['url'], tag), probe) is not None

    # But a raw quote that lands in page text changes nothing, so it is
    # still not a finding.
    text = f'<p>{token}"\'&lt;x{token}&gt;</p>'
    assert verdict(point, answer(point['url'], text), probe) is None

    # And a fully encoded reflection stays clean.
    assert verdict(point, answer(point['url'], f'<input value="{escape(probe)}">'), probe) is None


class ReflectLab:
    """
    Reflects `q` of `/s` raw, escapes `safe` of `/ok`, and echoes `cb` of
    `/js` inside a script string.
    """

    def __init__(self) -> None:
        self.sent: list = []

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import parse_qs, urlsplit

        self.sent.append((method, url))
        parts = urlsplit(url)
        q = parse_qs(parts.query, keep_blank_values=True)
        value = (q.get('q') or q.get('safe') or q.get('cb') or [''])[0]

        if parts.path == '/s':
            page = f'<html><body>Results for {value}</body></html>'
        elif parts.path == '/js':
            page = f'<html><script>var cb = "{value}";</script></html>'
        else:
            page = f'<html><body>Safe: {escape(value)}</body></html>'

        return {'url': url, 'status_code': 200, 'headers': HTML, 'body': page}


def test_the_engine_reports_reflected_xss_end_to_end() -> None:
    import asyncio

    from app.engines.base import FindingReport, ScanContext
    from app.engines.reflection import ReflectionEngine

    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=ReflectLab(), on_finding=sink,
        artifacts={'endpoints': ['/s?q={{payload}}', '/ok?safe={{payload}}', '/js?cb={{payload}}'], 'forms': []},
    )

    state = asyncio.run(ReflectionEngine().run(context))

    from app.engines.reflection import REQUEST_HEADERS

    assert state['checked'] == 3 + len(REQUEST_HEADERS)
    places = {(report.affected_url, report.affected_parameter, report.severity) for report in found}

    assert places == {('http://lab.test/s', 'q', 'medium'), ('http://lab.test/js', 'cb', 'high')}
    assert all(report.cwe_id == 'CWE-79' for report in found)
    assert ('http://lab.test/ok', 'safe', 'medium') not in places


def test_a_reflection_survives_a_redirect_that_drops_the_query() -> None:
    probe = marker()
    point = {'method': 'GET', 'url': f'http://shop.test/go?next={probe}', 'body': None, 'parameter': 'next'}
    landed = {'url': 'http://shop.test/landing', 'headers': HTML, 'body': f'<p>Welcome {probe}</p>'}
    result, _ = verdict(point, landed, probe)

    assert result == 'markup'


def test_a_reflected_path_segment_is_a_finding() -> None:
    from app.core.scanners.reflection import path_probe_points, path_verdict

    probe = marker()
    points = path_probe_points([{'method': 'GET', 'template': '/u/{{payload}}', 'parameter': 'path1', 'value': '7'}], 'http://shop.test/', probe)

    assert len(points) == 1 and points[0]['parameter'] == 'path1' and probe.split('<')[0][:6] in points[0]['url']

    result, _ = path_verdict({'url': points[0]['url'], 'headers': HTML, 'body': f'<p>Hello {probe}</p>'}, probe)

    assert result == 'markup'
    assert path_verdict({'url': points[0]['url'], 'headers': HTML, 'body': f'<p>Hello {escape(probe)}</p>'}, probe) is None


class PathReflectLab:
    def __init__(self) -> None:
        self.sent: list = []

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import unquote, urlsplit

        self.sent.append(url)
        segments = urlsplit(url).path.split('/')
        value = unquote(segments[2]) if len(segments) > 2 else ''

        return {'url': url, 'status_code': 200, 'headers': HTML, 'body': f'<html><body>Profile: {value}</body></html>'}


def test_the_engine_reports_reflected_xss_in_a_path() -> None:
    import asyncio

    from app.engines.base import FindingReport, ScanContext
    from app.engines.reflection import ReflectionEngine

    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=PathReflectLab(), on_finding=sink,
        artifacts={'endpoints': [], 'forms': [], 'path_points': [{'method': 'GET', 'template': '/user/{{payload}}', 'parameter': 'path2', 'value': '7'}]},
    )

    asyncio.run(ReflectionEngine().run(context))

    assert len(found) == 1
    assert found[0].affected_parameter == 'path2' and found[0].cwe_id == 'CWE-79'
    assert found[0].affected_url == 'http://lab.test/user/7'


class HeaderReflectLab:
    """
    Echoes the `Referer` header into the page unescaped; every other
    response is clean, so only the header probe should be a finding.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        referer = (headers or {}).get('Referer', '')

        return {'status_code': 200, 'url': url, 'headers': {'Content-Type': 'text/html'}, 'body': f'<html><body><p>Last seen from {referer}</p></body></html>'}


def test_the_engine_reports_reflected_xss_from_a_request_header() -> None:
    import asyncio

    from app.engines.base import FindingReport, ScanContext
    from app.engines.reflection import ReflectionEngine

    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=HeaderReflectLab(), on_finding=sink,
        artifacts={'endpoints': [], 'forms': []},
    )

    asyncio.run(ReflectionEngine().run(context))

    assert [r.affected_parameter for r in found] == ['header:Referer']
    assert found[0].cwe_id == 'CWE-79'


def test_json_probe_points_vary_one_field_at_a_time() -> None:
    from app.core.scanners.reflection import json_probe_points

    points = json_probe_points([{'method': 'POST', 'path': '/api/search', 'body': {'q': 'book', 'limit': 10, 'admin': True}}], 'http://shop.test/', 'PROBE')

    assert {point['parameter'] for point in points} == {'q', 'limit'}  # a bool field is not a text parameter to test

    q = next(point for point in points if point['parameter'] == 'q')
    assert q['method'] == 'POST' and q['url'] == 'http://shop.test/api/search'
    assert q['body'] == '{"q": "PROBE", "limit": 10, "admin": true}'


def test_json_probe_points_ignores_a_non_object_body() -> None:
    from app.core.scanners.reflection import json_probe_points

    assert json_probe_points([{'method': 'POST', 'path': '/x', 'body': 'not-an-object'}], 'http://shop.test/', 'PROBE') == []


def test_cookie_probe_points_vary_one_cookie_leaving_the_rest() -> None:
    from app.core.scanners.reflection import cookie_probe_points

    points = cookie_probe_points([('session', 'abc123'), ('locale', 'en'), ('empty', '')], 'http://shop.test/account', 'PROBE')

    assert {point['parameter'] for point in points} == {'cookie:session', 'cookie:locale'}  # a cookie with no value is not tested

    session = next(point for point in points if point['parameter'] == 'cookie:session')
    assert session['cookie'] == 'session=PROBE; locale=en'
    assert session['method'] == 'GET' and session['url'] == 'http://shop.test/account' and session['body'] is None

    locale = next(point for point in points if point['parameter'] == 'cookie:locale')
    assert locale['cookie'] == 'session=abc123; locale=PROBE'


def test_cookie_probe_points_tests_a_repeated_name_once() -> None:
    from app.core.scanners.reflection import cookie_probe_points

    points = cookie_probe_points([('session', 'a'), ('session', 'b')], 'http://shop.test/', 'PROBE')

    assert len(points) == 1


class CookieReflectLab:
    """
    Reflects the session cookie's value into the page unescaped, kept
    apart from any other cookie the jar carries.
    """

    def __init__(self) -> None:
        self.session_cookies = _FakeJar([('session', 'abc123'), ('theme', 'dark')])

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import parse_qsl

        pairs = dict(parse_qsl((headers or {}).get('Cookie', '').replace('; ', '&'), keep_blank_values=True))
        value = pairs.get('session', '')

        return {'status_code': 200, 'url': url, 'headers': HTML, 'body': f'<html><body><p>Welcome back {value}</p></body></html>'}


class _FakeCookie:
    def __init__(self, name: str, value: str) -> None:
        self.name = name
        self.value = value


class _FakeJar:
    def __init__(self, pairs) -> None:
        self.jar = [_FakeCookie(name, value) for name, value in pairs]


def test_the_engine_reports_reflected_xss_from_a_cookie() -> None:
    import asyncio

    from app.engines.base import FindingReport, ScanContext
    from app.engines.reflection import ReflectionEngine

    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=CookieReflectLab(), on_finding=sink,
        artifacts={'endpoints': [], 'forms': []},
    )

    asyncio.run(ReflectionEngine().run(context))

    assert [r.affected_parameter for r in found] == ['cookie:session']
    assert found[0].cwe_id == 'CWE-79' and found[0].affected_url == 'http://lab.test/'


class JsonReflectLab:
    """
    Reflects a JSON body's `name` field into the page unescaped.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        import json as _json

        value = str((_json.loads(body) if body else {}).get('name', ''))

        return {'status_code': 200, 'url': url, 'headers': HTML, 'body': f'<html><body><p>Hello {value}</p></body></html>'}


def test_the_engine_reports_reflected_xss_in_a_json_body_field() -> None:
    import asyncio

    from app.engines.base import FindingReport, ScanContext
    from app.engines.reflection import ReflectionEngine

    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=JsonReflectLab(), on_finding=sink,
        artifacts={'endpoints': [], 'forms': []},
        inputs={'json_points': [{'method': 'POST', 'path': '/api/profile', 'body': {'name': 'Ann'}}]},
    )

    asyncio.run(ReflectionEngine().run(context))

    assert [(r.affected_url, r.affected_parameter) for r in found] == [('http://lab.test/api/profile', 'name')]
    assert found[0].cwe_id == 'CWE-79'
