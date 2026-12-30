"""
Which ordinary explanations a proof calls for (`app.core.research.rivals`),
and which effects can be read off its answer.
"""

from types import SimpleNamespace
from typing import Any, List

import pytest

from app.core.research.functions import Request
from app.core.research.proof import Expect
from app.core.research.rivals import listed, rivals
from app.core.research.weighing import Exchange, idle_problem
from app.runtime.research.sender import shown
from app.schemas.proxy import FlowDetail, MessageBody


SLOW = Expect(type='dsl', dsl=['duration > 0.8'])

FOUND = Expect(type='word', words=['Bench'])


def ask(url: str = '/', **fields: Any) -> Request:
    return Request(**{'method': 'GET', 'url': f'http://shop.test{url}', **fields})


def kinds(request: Request, control: Request, *expect: Expect, status: int = 200) -> List[str]:
    return [rival.kind for rival in rivals(request, control, expect or (FOUND,), status)]


@pytest.mark.parametrize('payload, sent', [
    ("1'; SELECT pg_sleep(0.7)--", "1'; SELECT pg_sleep(0)--"), ("1' WAITFOR DELAY '0:0:5'--", "1' WAITFOR DELAY '0:0:0'--"), ('a; sleep 4', 'a; sleep 0'),
])
def test_a_delay_is_asked_for_again_without_one(payload: str, sent: str) -> None:
    [rival] = rivals(ask('/', method='POST', body_form={'q': payload}), ask('/', method='POST', body_form={'q': 'shoes'}), (SLOW,), 200)

    assert (rival.kind, rival.request.body_form) == ('no-delay', {'q': sent})


def test_each_proof_calls_for_its_own_explanations() -> None:
    assert kinds(ask('/?q=' + 'a' * 60), ask('/?q=a'), SLOW) == ['plain-text']
    assert kinds(ask('/?q={{7*7}}'), ask('/?q=7')) == ['bare-sum']
    assert kinds(ask('/?q={{7*7}}'), ask('/?q=7*7')) == [], 'the control already asks that'
    assert kinds(ask('/?file=../../etc/passwd'), ask('/?file=a.txt')) == ['name-alone']
    assert kinds(ask("/?id=1' AND '1'='1"), ask("/?id=1' AND '1'='2")) == ['other-truth']
    assert kinds(ask('/.env', account='none'), ask('/robots.txt', account='none')) == ['unknown-address']
    assert kinds(ask('/a', headers={'X-Role': 'admin'}), ask('/a', headers={'X-Role': 'guest'})) == ['without-header']
    assert kinds(ask('/orders/71', account='7'), ask('/orders/71', account='8')) == ['unknown-record', 'nobody']
    assert kinds(ask('/orders/71', method='DELETE'), ask('/orders/x', method='DELETE')) == [], 'nothing of its own is deleted'


def test_a_flag_or_an_error_names_no_record() -> None:
    assert kinds(ask('/list?all=1'), ask('/list?all=0')) == []
    assert kinds(ask('/list?sort=6'), ask('/list?sort=5')) == []
    assert kinds(ask('/item?id=66'), ask('/item?id=65'), status=404) == []


def test_what_is_sent_is_what_was_allowed() -> None:
    request, control = (ask('/login', method='POST', body_json={'email': name, 'n': 3}) for name in ('ann@shop.test', 'ann'))
    allowed = listed(request, control, (FOUND,))

    for rival in rivals(request, control, (FOUND,), 200):
        assert any(str(rival.request.body_json['email']) in line for line in allowed)

    assert allowed == listed(request, control, (FOUND,))


@pytest.mark.parametrize('sent, body, kind, idle', [
    ('<svg onload=a()>', '<p><svg onload=a()></p>', 'text/html', False),
    ('<svg onload=a()>', '{"q": "<svg onload=a()>"}', 'application/json', True),
    ('<svg onload=a()>', '<textarea name="t">x <svg onload=a()></textarea>', 'text/html', True),
    ('</textarea><svg onload=a()>', '<textarea name="t"></textarea><svg onload=a()></textarea>', 'text/html', False),
    ('<svg onload=a()>', '<input value="<svg onload=a()>">', 'text/html', True),
    ('<svg onload=a()>', '<textarea><svg onload=a()></textarea><p><svg onload=a()></p>', 'text/html', False),
])
def test_markup_counts_where_it_is_markup(sent: str, body: str, kind: str, idle: bool) -> None:
    request = ask('/', method='POST', body_form={'q': sent})
    flow = SimpleNamespace(id=1, status_code=200, error=None, duration_ms=1, response_headers=[('Content-Type', kind)], response_body=SimpleNamespace(content=body, encoding='utf-8', size=len(body)))
    first = Exchange(request, flow)

    assert (idle_problem([Expect(type='word', words=['<svg onload=a()>'])], first, [first]) is not None) is idle


def test_a_secret_phantom_hides_is_not_taken_for_a_protected_one() -> None:
    def flow(body: str) -> FlowDetail:
        return FlowDetail(
            id=1, source='replay', method='GET', scheme='http', host='shop.test', port=80, path='/', url='http://shop.test/', in_scope=True, status_code=200, request_headers=[], response_headers=[],
            response_body=MessageBody(encoding='utf-8', content=body, size=len(body), truncated=False),
        )

    leaked, protected = shown(flow('{"password": "correct-horse-battery"}')), shown(flow('{"code": "••••••••"}'))

    assert 'correct-horse' not in leaked['body'] and leaked['hidden_by_phantom'].startswith('1 ')
    assert 'hidden_by_phantom' not in protected
