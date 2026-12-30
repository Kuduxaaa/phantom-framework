"""
Which ordinary explanations a proof calls for (`app.core.research.rivals`),
and which effects can be read off its answer.
"""

import asyncio
import json

from types import SimpleNamespace
from typing import Any, List

import pytest

from app.bench.proofing import LoopbackSender
from app.core.research.functions import ProofStep, Request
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


class Recorder(LoopbackSender):
    """
    The real gate in front of an application that answers from a function.
    """

    def __init__(self, answer: Any):
        super().__init__(None, None)
        self.answer, self.out = answer, []

    async def send(self, request: Request, reserve: bool = False) -> FlowDetail:
        self.sent += 1
        self.out.append(request)
        status, body = self.answer(request)

        return FlowDetail(
            id=self.sent, source='replay', method=request.method, scheme='http', host='shop.test', port=80, path='/', url=request.url, in_scope=True, status_code=status, duration_ms=5,
            request_headers=[], response_headers=[], response_body=MessageBody(encoding='utf-8', content=body, size=len(body), truncated=False),
        )


@pytest.mark.parametrize('method, step, controls', [('GET', None, 5), ('POST', None, 2), ('GET', 'POST', 2), ('GET', 'GET', 5)])
def test_a_control_that_changes_data_is_sent_as_often_as_was_allowed(method: str, step: Any, controls: int) -> None:
    sender = Recorder(lambda request: (500, 'SQLSTATE') if "'" in request.url else (200, 'fine'))
    steps = [ProofStep(request=ask('/setup', method=step))] if step else None
    asyncio.run(sender.prove(ask("/a?q=x'", method=method), ask('/a?q=x', method=method), [Expect(type='word', words=['SQLSTATE'])], steps))

    assert sum(request.url.endswith('q=x') for request in sender.out) == controls


@pytest.mark.parametrize('step', [None, 'GET'])
def test_what_follows_a_post_was_listed_word_for_word(step: Any) -> None:
    """
    With a step that captures a value the final request is not known when
    the user is asked, so nothing follows.
    """

    sender = Recorder(lambda request: (401, 'wrong password') if '@' in str(request.body_json) else (200, 'token=n71'))
    steps = [ProofStep.model_validate({'request': {'method': 'GET', 'url': 'http://shop.test/form'}, 'extractors': [{'name': 'nonce', 'regex': ['token=(\\w+)']}]})] if step else None
    nonce = '{{nonce}}' if step else 'n71'
    request, control = (ask('/login', method='POST', body_json={'email': name, 'nonce': nonce}) for name in ('ann@shop.test', 'ann'))
    expect = [Expect(type='word', words=['wrong password'])]
    allowed = listed(request, control, expect, steps or [])
    asyncio.run(sender.prove(request, control, expect, steps))
    known = [{'email': name, 'nonce': 'n71'} for name in ('ann@shop.test', 'ann')]
    more = [item for item in sender.out if item.method == 'POST' and item.body_json not in known]

    assert (len(more), len(allowed)) == ((0, 0) if step else (1, 1))
    assert all(f'{item.method} {item.url} with {json.dumps(item.body_json, ensure_ascii=False)}' in allowed for item in more)
