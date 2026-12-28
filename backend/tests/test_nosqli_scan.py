"""
The scanner's own NoSQL-injection check: a JSON body field's value is
replaced with a query operator rather than appended to. An operator built
to match almost any value answers the same as the field's own value while
one built to match a value nothing has answers differently, or a malformed
`$regex` draws a database error the field's own value does not. A page that
answers the same to every value is not reported.
"""

import asyncio
import json

from app.core.scanners.nosqli import ERROR_OPERATOR, FALSE_OPERATOR, NO_SUCH_VALUE, TRUE_OPERATOR, error_engine, plan, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.nosqli import NoSqlInjectionEngine


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body, 'blocked': False}


MONGO_ERROR = 'MongoServerError: Regular expression is invalid'


def test_a_mongo_error_is_recognised() -> None:
    assert error_engine(MONGO_ERROR) == 'MongoDB'
    assert error_engine('<p>no error here</p>') is None


def test_an_error_only_on_the_regex_probe_is_a_finding() -> None:
    base = answer('<p>Welcome root</p>')
    answers = {
        'true':  answer('<p>Welcome root</p>'),
        'false': answer('<p>Invalid credentials</p>'),
        'error': answer(MONGO_ERROR, status=500),
    }

    assert verdict(base, answers, 'root') == ('error', 'MongoDB')


def test_a_true_false_difference_is_a_finding() -> None:
    base = answer('<p>Welcome root</p>')
    answers = {
        'true':  answer('<p>Welcome root</p>'),
        'false': answer('<p>Invalid credentials</p>'),
        'error': answer('<p>Invalid credentials</p>'),
    }

    found = verdict(base, answers, 'root')

    assert found is not None and found[0] == 'boolean'


def test_the_same_answer_to_every_probe_is_not_a_finding() -> None:
    same = answer('<p>Invalid credentials</p>')

    assert verdict(same, {'true': same, 'false': same, 'error': same}, 'root') is None


def test_a_status_change_alone_is_not_a_finding() -> None:
    base = answer('<p>Welcome root</p>')
    answers = {
        'true':  answer('<p>Welcome root</p>'),
        'false': answer('<p>Not found</p>', status=404),
        'error': answer('<p>Welcome root</p>'),
    }

    assert verdict(base, answers, 'root') is None


def test_the_plan_replaces_one_json_field_at_a_time() -> None:
    points = [{'method': 'POST', 'path': '/api/login', 'body': {'username': 'root', 'admin': True}}]
    items = plan(points, 'http://x.test/', 60)

    assert [item['parameter'] for item in items] == ['username']

    item = items[0]
    assert item['method'] == 'POST' and item['affected_url'] == 'http://x.test/api/login' and item['value'] == 'root'
    assert set(item['requests']) == {'base', 'true', 'false', 'error'}
    assert item['requests']['base']['headers'] == {'Content-Type': 'application/json'}

    assert json.loads(item['requests']['true']['body']) == {'username': TRUE_OPERATOR, 'admin': True}
    assert json.loads(item['requests']['false']['body']) == {'username': FALSE_OPERATOR, 'admin': True}
    assert json.loads(item['requests']['error']['body']) == {'username': ERROR_OPERATOR, 'admin': True}
    assert json.loads(item['requests']['base']['body']) == {'username': 'root', 'admin': True}


def test_the_plan_ignores_a_non_object_body() -> None:
    assert plan([{'method': 'POST', 'path': '/api/login', 'body': 'not an object'}], 'http://x.test/', 60) == []


def _matches(stored: str, probe) -> bool:
    if isinstance(probe, dict):
        if '$ne' in probe:
            return stored != probe['$ne']
        if '$eq' in probe:
            return stored == probe['$eq']

        return False

    return stored == probe


class MongoLoginLab:
    """
    `/api/login` matches its JSON body's `username` field against one
    account the way a naive MongoDB query would: an operator object is
    evaluated against the stored value, a plain value must equal it
    exactly. The real account's own value draws the welcome page
    whichever way it is asked for; nothing else does.
    """

    ACCOUNT = 'root'

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        posted = json.loads(body) if body else {}

        if _matches(self.ACCOUNT, posted.get('username')):
            return answer('<p>Welcome root</p>')

        return answer('<p>Invalid credentials</p>')


class SafeLoginLab:
    """`/api/login` reads `username` only as a string, never as an operator."""

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        posted = json.loads(body) if body else {}
        matched = isinstance(posted.get('username'), str) and posted['username'] == 'root'

        return answer('<p>Welcome root</p>' if matched else '<p>Invalid credentials</p>')


def _run(lab) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        inputs={'json_points': [{'method': 'POST', 'path': '/api/login', 'body': {'username': 'root'}}]},
    )

    state = asyncio.run(NoSqlInjectionEngine().run(context))

    return [state, found]


def test_the_engine_finds_nosql_injection_end_to_end() -> None:
    state, found = _run(MongoLoginLab())

    assert state['checked'] == 1 and state['boolean'] == 1
    assert [(r.affected_url, r.affected_parameter, r.cwe_id, r.severity) for r in found] == [('http://lab.test/api/login', 'username', 'CWE-943', 'high')]


def test_the_engine_is_silent_on_a_safe_login() -> None:
    state, found = _run(SafeLoginLab())

    assert state == {'checked': 1, 'error': 0, 'boolean': 0}
    assert found == []
