"""
The scanner's own database-injection check: it sends a parameter a
quote-closing value and always-true against always-false conditions and
reads how the answers differ. A database error the normal value did not
draw, or a page that follows the conditions, is reported; a reflecting or
dynamic page that does neither is not.
"""

import asyncio

from app.core.scanners.sqli import error_engine, probes, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.injection import InjectionEngine


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def test_error_strings_name_the_engine() -> None:
    assert error_engine('You have an error in your SQL syntax; check the manual') == 'MySQL'
    assert error_engine('ORA-00933: SQL command not properly ended') == 'Oracle'
    assert error_engine('a perfectly ordinary page') is None


def test_a_node_sqlite_error_is_recognised() -> None:
    # The shape Sequelize/better-sqlite3 (e.g. OWASP Juice Shop) returns for
    # a broken query, in an HTML error page and as a raw message.
    assert error_engine('<title>Error: SQLITE_ERROR: near "\'%\'": syntax error</title>') == 'SQLite'
    assert error_engine('{"error":"SQLITE_ERROR: near \\"foo\\": syntax error"}') == 'SQLite'
    assert error_engine('the site is temporarily unavailable') is None


def test_the_probes_close_a_quote_and_pair_true_with_false() -> None:
    plan = {step['label']: step['value'] for step in probes('7')}

    assert plan['break'] == "7'"
    assert plan['true'] == "7' AND '1'='1" and plan['false'] == "7' AND '1'='2"
    assert plan['ntrue'] == '7 AND 1=1' and plan['nfalse'] == '7 AND 1=2'


def test_a_database_error_is_a_finding() -> None:
    baseline = answer('<h1>Widget</h1>')
    answers = {'break': answer('Warning: mysqli_query(): You have an error in your SQL syntax')}

    assert verdict(baseline, answers, '1') == ('error', 'MySQL')


def test_a_canned_sql_looking_message_on_every_answer_is_not_a_finding() -> None:
    page = answer('<p>Tip: you have an error in your SQL syntax? Contact support.</p>')
    answers = {label: page for label in ('break', 'true', 'false', 'ntrue', 'nfalse')}

    assert verdict(answer('<h1>Home</h1>'), answers, '1') is None


def test_a_true_false_split_is_a_finding() -> None:
    baseline = answer('<h1>Widget</h1><p>In stock, ships today</p>')
    answers = {
        'break': answer('<h1>Widget</h1><p>In stock, ships today</p>'),
        'true': answer('<h1>Widget</h1><p>In stock, ships today</p>'),
        'false': answer('<h1>Not found</h1>'),
        'ntrue': answer('<h1>Widget</h1><p>In stock, ships today</p>'),
        'nfalse': answer('<h1>Not found</h1>'),
    }
    result, meaning = verdict(baseline, answers, '1')

    assert result == 'boolean' and 'steer' in meaning


def test_a_parameter_that_only_reflects_is_not_a_finding() -> None:
    baseline = answer('<p>Results for 1</p>')
    answers = {
        'break': answer("<p>Results for 1'</p>"),
        'true': answer("<p>Results for 1' AND '1'='1</p>"),
        'false': answer("<p>Results for 1' AND '1'='2</p>"),
        'ntrue': answer('<p>Results for 1 AND 1=1</p>'),
        'nfalse': answer('<p>Results for 1 AND 1=2</p>'),
    }

    assert verdict(baseline, answers, '1') is None


def test_a_page_that_ignores_the_value_is_not_a_finding() -> None:
    page = answer('<h1>Welcome</h1><p>the same for every request</p>')
    answers = {label: page for label in ('break', 'true', 'false', 'ntrue', 'nfalse')}

    assert verdict(page, answers, '1') is None


def test_an_error_already_in_the_baseline_is_not_blamed_on_the_probe() -> None:
    baseline = answer('You have an error in your SQL syntax already')
    answers = {'break': answer('You have an error in your SQL syntax already')}

    assert verdict(baseline, answers, '1') is None


def test_a_numeric_path_segment_is_injected_into_the_path() -> None:
    from app.core.scanners.sqli import plan

    items = plan([], [], 'http://x.test/', {}, 60, [{'method': 'GET', 'template': '/product/{{payload}}/reviews', 'parameter': 'path2', 'value': '42'}])

    assert len(items) == 1
    item = items[0]

    assert item['affected_url'] == 'http://x.test/product/42/reviews'
    assert item['requests']['base']['url'] == 'http://x.test/product/42/reviews'
    assert item['requests']['true']['url'] == 'http://x.test/product/42%27%20AND%20%271%27%3D%271/reviews'
    assert '?' not in item['requests']['true']['url'] and item['requests']['true']['body'] is None


class PathLab:
    """
    `/product/<id>` puts the id straight into a query: a quote closes it
    into an error, an always-true id returns the product and an always-false
    one returns nothing.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import unquote, urlsplit

        segment = unquote(urlsplit(url).path.split('/')[2])

        if segment.endswith("'") and segment.count("'") % 2 == 1:
            return answer('<html>You have an error in your SQL syntax</html>')

        if segment in ('42', "42' AND '1'='1", '42 AND 1=1'):
            return answer('<h1>Widget 42</h1><p>In stock</p>')

        return answer('<h1>Not found</h1>')


def test_the_engine_finds_sql_injection_in_a_path_segment() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=PathLab(), on_finding=sink,
        artifacts={'endpoints': [], 'forms': [], 'path_points': [{'method': 'GET', 'template': '/product/{{payload}}', 'parameter': 'path2', 'value': '42'}]},
    )

    asyncio.run(InjectionEngine().run(context))

    assert [(r.affected_url, r.affected_parameter) for r in found] == [('http://lab.test/product/42', 'path2')]


class SqlLab:
    """
    `/item?id=` reaches a query: a quote draws a MySQL error, an always-true
    condition returns the product and an always-false one returns nothing.
    `/search?q=` only reflects its value.
    """

    def __init__(self) -> None:
        self.sent: list = []

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import parse_qs, urlsplit

        self.sent.append(url)
        parts = urlsplit(url)
        query = parse_qs(parts.query, keep_blank_values=True)

        if parts.path == '/item':
            value = (query.get('id') or [''])[0]

            if value.endswith("'") and value.count("'") % 2 == 1:
                return answer('Warning: you have an error in your SQL syntax near "\'"')

            if value in ('1', "1' AND '1'='1", '1 AND 1=1'):
                return answer('<h1>Widget</h1><p>In stock, ships today</p>')

            return answer('<h1>Not found</h1>')

        return answer(f'<p>Results for {(query.get("q") or [""])[0]}</p>')


class FlakyLab:
    """
    `/item?id=` shows a true/false split only the first time the false
    condition is asked, then answers the same for everything, as a page
    that varies on its own would. A boolean reading must not survive it.
    """

    def __init__(self) -> None:
        self.false_seen = 0

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import parse_qs, urlsplit

        value = (parse_qs(urlsplit(url).query, keep_blank_values=True).get('id') or [''])[0]

        if value == "1' AND '1'='2":
            self.false_seen += 1

            if self.false_seen == 1:
                return answer('<h1>Not found</h1>')

        return answer('<h1>Widget</h1><p>In stock, ships today</p>')


def test_a_one_off_split_is_not_confirmed() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 1}},
        http=FlakyLab(), on_finding=sink,
        artifacts={'endpoints': ['/item?id={{payload}}'], 'forms': []},
    )

    asyncio.run(InjectionEngine().run(context))

    assert found == []


class FlakyErrorLab:
    """
    `/item?id=` returns a SQL error only the first time a quote is sent,
    then answers the same for everything, as a page that errored once on
    its own would. An error reading must not survive it either.
    """

    def __init__(self) -> None:
        self.error_seen = 0

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import parse_qs, urlsplit

        value = (parse_qs(urlsplit(url).query, keep_blank_values=True).get('id') or [''])[0]

        if value.endswith("'") and value.count("'") % 2 == 1:
            self.error_seen += 1

            if self.error_seen == 1:
                return answer('Warning: you have an error in your SQL syntax near "\'"')

        return answer('<h1>Widget</h1><p>In stock, ships today</p>')


def test_a_one_off_database_error_is_not_confirmed() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 1}},
        http=FlakyErrorLab(), on_finding=sink,
        artifacts={'endpoints': ['/item?id={{payload}}'], 'forms': []},
    )

    asyncio.run(InjectionEngine().run(context))

    assert found == []


class StringLab:
    """
    `/search?q=` reaches a string lookup: the crawl saw `q=book`, so only
    the value the crawl observed returns rows. A bare `1` would match
    nothing and the true/false split would never show.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import parse_qs, urlsplit

        value = (parse_qs(urlsplit(url).query, keep_blank_values=True).get('q') or [''])[0]

        if value in ('book', "book' AND '1'='1"):
            return answer('<ul><li>The Book of Phantom</li><li>Booking</li></ul>')

        return answer('<p>No results</p>')


def test_a_string_parameter_is_tested_with_the_value_the_crawl_saw() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=StringLab(), on_finding=sink,
        artifacts={
            'endpoints': ['/search?q={{payload}}'],
            'forms': [],
            'parameter_values': [{'method': 'GET', 'path': '/search', 'parameter': 'q', 'value': 'book'}],
        },
    )

    asyncio.run(InjectionEngine().run(context))

    assert [(r.affected_url, r.affected_parameter) for r in found] == [('http://lab.test/search', 'q')]


def test_the_engine_reports_sql_injection_end_to_end() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    lab = SqlLab()
    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/item?id={{payload}}', '/search?q={{payload}}'], 'forms': []},
    )

    state = asyncio.run(InjectionEngine().run(context))

    assert state['checked'] == 2
    places = {(report.affected_url, report.affected_parameter) for report in found}

    assert ('http://lab.test/item', 'id') in places
    assert ('http://lab.test/search', 'q') not in places
    assert all(report.cwe_id == 'CWE-89' and report.severity == 'high' for report in found)


def test_a_json_body_field_becomes_its_own_test() -> None:
    from app.core.scanners.sqli import plan

    items = plan([], [], 'http://x.test/', {}, 60, (), [{'method': 'POST', 'path': '/api/search', 'body': {'q': 'book', 'page': 1, 'safe': True}}])
    fields = {item['parameter'] for item in items}

    assert fields == {'q', 'page'}
    q = next(item for item in items if item['parameter'] == 'q')

    assert q['method'] == 'POST' and q['affected_url'] == 'http://x.test/api/search' and q['value'] == 'book'
    assert q['requests']['base']['headers'] == {'Content-Type': 'application/json'}

    import json as _json

    assert _json.loads(q['requests']['true']['body']) == {'q': "book' AND '1'='1", 'page': 1, 'safe': True}


class JsonApiLab:
    """
    `/api/search` reaches a query through its JSON `q` field: a quote draws a
    MySQL error, a balanced value does not.
    """

    def __init__(self) -> None:
        self.content_types: list = []

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        import json as _json

        self.content_types.append((headers or {}).get('Content-Type'))
        value = str((_json.loads(body) if body else {}).get('q', ''))

        if value.endswith("'") and value.count("'") % 2 == 1:
            return answer('Warning: you have an error in your SQL syntax near "\'"')

        return answer('<ul><li>The Book of Phantom</li></ul>')


def test_the_engine_finds_sql_injection_in_a_json_body_field() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    lab = JsonApiLab()
    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': [], 'forms': []},
        inputs={'json_points': [{'method': 'POST', 'path': '/api/search', 'body': {'q': 'book'}}]},
    )

    asyncio.run(InjectionEngine().run(context))

    assert [(r.affected_url, r.affected_parameter, r.cwe_id) for r in found] == [('http://lab.test/api/search', 'q', 'CWE-89')]
    assert 'application/json' in lab.content_types


def test_a_session_cookie_is_injected_leaving_the_rest_of_the_jar() -> None:
    from app.core.scanners.sqli import plan

    items = plan([], [], 'http://x.test/', {}, 60, cookies=[('session', 'abc123'), ('locale', 'en')])

    assert {item['parameter'] for item in items} == {'cookie:session', 'cookie:locale'}

    session = next(item for item in items if item['parameter'] == 'cookie:session')
    assert session['affected_url'] == 'http://x.test/'
    assert session['requests']['base']['headers']['Cookie'] == 'session=abc123; locale=en'
    assert session['requests']['true']['headers']['Cookie'] == "session=abc123' AND '1'='1; locale=en"
    assert session['requests']['true']['url'] == 'http://x.test/' and session['requests']['true']['body'] is None


class _FakeCookie:
    def __init__(self, name: str, value: str) -> None:
        self.name = name
        self.value = value


class _FakeJar:
    def __init__(self, pairs) -> None:
        self.jar = [_FakeCookie(name, value) for name, value in pairs]


class CookieSqlLab:
    """
    The session cookie reaches a query: a quote draws a MySQL error, an
    always-true condition returns the account page and an always-false
    one does not.
    """

    def __init__(self) -> None:
        self.session_cookies = _FakeJar([('session', 'abc123')])

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import parse_qsl

        value = dict(parse_qsl((headers or {}).get('Cookie', '').replace('; ', '&'), keep_blank_values=True)).get('session', '')

        if value.endswith("'") and value.count("'") % 2 == 1:
            return answer('Warning: you have an error in your SQL syntax near "\'"')

        if value in ('abc123', "abc123' AND '1'='1", 'abc123 AND 1=1'):
            return answer('<h1>Account</h1><p>Welcome back</p>')

        return answer('<h1>Not found</h1>')


def test_the_engine_finds_sql_injection_in_a_cookie() -> None:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=CookieSqlLab(), on_finding=sink,
        artifacts={'endpoints': [], 'forms': []},
    )

    asyncio.run(InjectionEngine().run(context))

    assert [(r.affected_url, r.affected_parameter, r.cwe_id) for r in found] == [('http://lab.test/', 'cookie:session', 'CWE-89')]


def test_a_true_false_split_survives_per_request_tokens() -> None:
    content = '<h1>Widget</h1><p>In stock, ships today to your address</p>' * 2
    token = lambda n: f'<input name="csrf" value="{n * 40}">'
    baseline = answer(content + token('A'))
    answers = {
        'break':  answer(content + token('B')),
        'true':   answer(content + token('C')),
        'false':  answer('<h1>Not found</h1>' + token('D')),
        'ntrue':  answer(content + token('E')),
        'nfalse': answer('<h1>Not found</h1>' + token('F')),
    }
    result, _ = verdict(baseline, answers, '1')

    assert result == 'boolean'


def _timed(url: str, body, slow: float, fast: float) -> dict:
    """A response whose time depends on whether a real sleep payload is in it."""
    from urllib.parse import unquote_plus

    text = (unquote_plus(url) + ' ' + unquote_plus(body or '')).lower()
    sleeps = 'sleep(6)' in text or 'pg_sleep(6)' in text or "waitfor delay '0:0:6'" in text

    return {**answer('<h1>Catalogue</h1><p>In stock</p>'), 'elapsed': slow if sleeps else fast}


class TimedLab:
    """
    `/p?id=` runs the value in a query that reveals nothing in the body and
    gives no page difference, but a genuine sleep payload holds the answer
    back while the zero-delay control and everything else returns at once.
    Only a time delay can catch it.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        return _timed(url, body, slow=6.4, fast=0.05)


class SlowSiteLab:
    """
    Every answer is slow, sleep payload or not, as a loaded or distant site
    would be. The control is just as slow as the payload, so there is no
    margin and nothing should be reported.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        return {**answer('<h1>Catalogue</h1>'), 'elapsed': 6.6}


class OneSlowLab:
    """
    The very first sleep payload happens to be slow once, as a single jittery
    answer would be; every other answer, the re-sent payload included, is
    fast. The second look does not reproduce the delay, so it is not a finding.
    """

    def __init__(self) -> None:
        self.slow_seen = 0

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        from urllib.parse import unquote_plus

        text = (unquote_plus(url) + ' ' + unquote_plus(body or '')).lower()

        if 'sleep(6)' in text or 'pg_sleep(6)' in text or "waitfor delay '0:0:6'" in text:
            self.slow_seen += 1

            if self.slow_seen == 1:
                return {**answer('<h1>Catalogue</h1>'), 'elapsed': 6.5}

        return {**answer('<h1>Catalogue</h1>'), 'elapsed': 0.05}


def _run(lab) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/p?id={{payload}}'], 'forms': []},
    )

    asyncio.run(InjectionEngine().run(context))

    return found


def test_a_time_delay_blind_injection_is_a_finding() -> None:
    found = _run(TimedLab())

    assert [(r.affected_url, r.affected_parameter, r.cwe_id) for r in found] == [('http://lab.test/p', 'id', 'CWE-89')]
    assert found[0].title == 'SQL injection (time-based blind)'


def test_a_uniformly_slow_site_is_not_a_time_finding() -> None:
    assert _run(SlowSiteLab()) == []


def test_a_single_slow_answer_is_not_confirmed() -> None:
    assert _run(OneSlowLab()) == []
