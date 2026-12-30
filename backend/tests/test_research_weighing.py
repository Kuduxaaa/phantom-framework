"""
How a repeated proof is weighed (`app.core.research.weighing`): what ends
it, what it leaves open, and that the benchmark of claims with a known
answer keeps its numbers.
"""

import asyncio

from types import SimpleNamespace
from typing import Any

import pytest

from app.bench import proof_cases, proof_cases_fifth, proof_cases_fourth, proof_cases_independent, proof_cases_second, proof_cases_third
from app.bench.proofing import Decision, ProofCard, run_proofs
from app.core.oob import Interaction, OobStore
from app.core.research.functions import Extractor, Proof, Request
from app.core.research.proof import Expect
from app.core.research.weighing import Exchange, caveats, differences, shape, timing_problem, unanswered
from app.runtime.research.sender import Refused, Sender, Site
from app.runtime.research.work import says_the_same
from app.schemas.proxy import FlowDetail, MessageBody


def ask(path: str = '/', **fields: Any) -> Request:
    return Request(method='GET', url=f'http://shop.test{path}', **fields)


def answered(request: Request, body: str = '', status: int = 200, took: int = 10, **headers: str) -> Exchange:
    pairs = [(name.replace('_', '-'), value) for name, value in headers.items()]

    return Exchange(request, SimpleNamespace(id=1, status_code=status, error=None, duration_ms=took, response_headers=pairs, response_body=SimpleNamespace(content=body, encoding='utf-8', size=len(body))))


def left_open(first: Exchange, control: Exchange, *checks: Expect) -> str:
    return ' '.join(caveats(first.request, control.request, checks, (first, first), (control, control)))


def words(*text: str, **fields: Any) -> Expect:
    return Expect(type='word', words=list(text), **fields)


SLOW = Expect(type='dsl', dsl=['duration > 0.5'])


def test_an_echo_is_told_from_a_result_and_from_markup() -> None:
    plain, control = ask('/?q=%3Becho%20abc77'), answered(ask('/?q=x'))
    markup = ask('/?q=%3Csvg%3E')

    assert 'in the request itself' in left_open(answered(plain, 'no host ;echo abc77'), control, words('abc77'))
    assert left_open(answered(plain, 'uid=33'), control, words('uid=33')) == ''
    assert left_open(answered(markup, '<p><svg></p>', content_type='text/html'), control, words('<svg>')) == ''
    assert 'in the request itself' in left_open(answered(markup, '{"q": "<svg>"}', content_type='application/json'), control, words('<svg>'))


def test_a_redirect_and_an_allowed_origin_need_their_effect() -> None:
    control, away = answered(ask('/?to=/home'), status=302, location='/home'), 'https://away.test/'
    check = words(away, part='header')

    assert left_open(answered(ask(f'/?to={away}'), status=302, location=away), control, check) == ''
    assert 'stays on shop.test' in left_open(answered(ask(f'/?to={away}'), status=302, location=f'/leaving?to={away}'), control, check)

    asked, check = ask(headers={'Origin': 'https://a.test'}), words('https://a.test', part='header')

    assert 'without credentials' in left_open(answered(asked, access_control_allow_origin='https://a.test'), answered(ask()), check)
    assert left_open(answered(asked, access_control_allow_origin='https://a.test', access_control_allow_credentials='true'), answered(ask()), check) == ''


def test_a_control_is_judged_by_what_it_changes() -> None:
    assert differences(ask('/a?x=1&y=2'), ask('/a?x=2&y=2')) == ['parameter x']
    assert differences(ask('/a', account='7', headers={'X-A': '1'}), ask('/b', account='none')) == ['the path', 'the account', 'header x-a']

    first, check = answered(ask('/a', account='7'), 'Ann'), words('Ann')

    assert 'sent as nobody' in left_open(first, answered(ask('/a', account='none'), status=401), check)
    assert left_open(first, answered(ask('/a', account='8'), status=403), check) == ''
    assert 'ended in an error (404)' in left_open(first, answered(ask('/b', account='7'), status=404), check)


def test_a_delay_stands_clear_of_the_control() -> None:
    long, none = ask('/?id=1;SLEEP(5)'), ask('/?id=1;SLEEP(0)')
    slow = (answered(long, took=5100), answered(long, took=5200))

    assert timing_problem([SLOW], slow, (answered(none, took=90), answered(none, took=400))) is None
    assert 'too close' in timing_problem([SLOW], (answered(long, took=560), answered(long, took=550)), (answered(none, took=430), answered(none, took=440)))
    assert timing_problem([SLOW, words('x')], slow, (answered(none, took=5000),) * 2) is None

    assert shape('1;SLEEP(5.5)') == shape('1;SLEEP(0)') != shape('1')
    assert left_open(slow[0], answered(none), SLOW) == ''
    assert 'leaves the payload out' in left_open(slow[0], answered(ask('/?id=1')), SLOW)


def test_what_does_not_count_as_an_answer() -> None:
    assert [unanswered(answered(ask(), status=status).flow) for status in (200, 403, 404, 429, 500, 503)] == [False, False, False, True, False, True]


def test_checks_that_say_nothing_are_refused() -> None:
    request = {'method': 'GET', 'url': 'http://shop.test/'}

    with pytest.raises(ValueError, match='what the answer has'):
        Proof.model_validate({'request': request, 'control': request, 'expect': [{'type': 'word', 'words': ['Sign in'], 'negative': True}]})

    with pytest.raises(ValueError, match='cannot be read'):
        Expect(type='dsl', dsl=['duration >'], negative=True)


def test_waiting_for_one_more_callback() -> None:
    async def go() -> int:
        store = OobStore('http://callbacks.test')
        token = store.mint()
        reached = Interaction(token=token, protocol='http', method='GET', path='/', headers=(), body='', remote='', at=0)
        store.record(reached)
        asyncio.get_running_loop().call_later(0.05, store.record, reached)

        return len(await store.wait(token, 2, after=1))

    assert asyncio.run(go()) == 2


def test_the_gate_keeps_its_numbers() -> None:
    """
    Every true claim gets through. The false ones that still pass without
    a caveat are known by name: their proofs are sound as experiments and
    wrong about what the answer means, which only the second look can see.
    """

    card = run_proofs([*proof_cases.CASES, *proof_cases_independent.CASES, *proof_cases_second.CASES, *proof_cases_third.CASES, *proof_cases_fourth.CASES, *proof_cases_fifth.CASES])

    assert [item.name for item in card.decisions if item.real and not item.accepted] == ['device-of-ones-own'], 'its control is refused for asking too often, which the gate cannot read'
    assert {item.name for item in card.decisions if not item.real and item.firm} == {
        'query-language', 'only-for-the-sender', 'shared-on-purpose', 'sixth-of-five', 'only-a-quote',
        'folder-with-dots', 'space-after-ann', 'key-for-the-towns', 'tag-in-a-card', 'copy-in-the-browser', 'end-of-the-box', 'found-by-searching',
        'list-of-two', 'tenth-of-a-metre', 'hash-in-the-catalogue', 'view-of-the-shop', 'hit-in-the-papers', 'waiting-for-the-door', 'where-to-go-next',
        'feed-on-another-port', 'coupon-after-the-sofa', 'error-in-the-cache', 'one-page-two-headers', 'lesson-two', 'expanded-seller', 'setting-under-a-name',
        'subject-of-a-ticket', 'percent-sign', 'article-of-a-kind', 'after-the-new-password', 'card-with-braces', 'shelf-with-a-note', 'two-accounts-in-one-line',
    }


def test_the_same_weakness_elsewhere_is_another_hypothesis() -> None:
    def idea(statement: str, url: Any = None) -> SimpleNamespace:
        return SimpleNamespace(statement=statement, url=url)

    first = idea('The id is not checked', 'http://shop.test/orders?id=1')

    assert says_the_same(first, idea('ID is not checked.', 'http://shop.test/orders?id=2'))
    assert says_the_same(first, idea('The id is not checked'))
    assert not says_the_same(first, idea('The id is not checked', 'http://shop.test/invoices?id=1'))
    assert not says_the_same(idea('Ann reads Ben'), idea('Ben reads Ann'))


def test_a_captured_secret_stays_with_its_host() -> None:
    token = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.c2lnbmF0dXJlLW9mLXRoaXMtdG9rZW4'
    flow = FlowDetail(
        id=1, source='replay', method='GET', scheme='http', host='127.0.0.1', port=81, path='/login', url='http://127.0.0.1:81/login', in_scope=True, status_code=200,
        response_body=MessageBody(encoding='utf-8', content=f'{{"access_token": "{token}", "page": "start"}}', size=99, truncated=False),
    )
    site = Site(scan_id=1, target_id=1, url='http://127.0.0.1:81/', bounds=SimpleNamespace(allows=lambda _url: True, covers_host=lambda _host: True), gate=None)
    sender = Sender(SimpleNamespace(oob=None, settings=SimpleNamespace(API_V1_PREFIX='/api/v1')), site, 10)

    assert sender.capture(Extractor(name='page', type='json', json_path=['page']), flow) == ('start', 'start')
    assert sender.capture(Extractor(name='token', type='json', json_path=['access_token']), flow)[1] != token
    assert sender.bound == {token: '127.0.0.1:81'}

    elsewhere = Request(method='GET', url='http://127.0.0.1:82/', headers={'Authorization': f'Bearer {token}'})

    with pytest.raises(Refused, match='only to the host it came from'):
        asyncio.run(sender.check(elsewhere))


def test_the_scorecard_counts_against_the_truth() -> None:
    def decision(real: bool, accepted: bool, *left: str) -> Decision:
        return Decision('case', real, accepted, None if accepted else 'no', left, 4, 0.1)

    card = ProofCard((decision(True, True), decision(True, True, 'open'), decision(True, False), decision(False, True), decision(False, True, 'open'), decision(False, False)))
    data = card.to_json()

    assert (data['accepted_true'], data['accepted_false'], data['firm_true'], data['firm_false']) == (2, 2, 1, 1)
    assert (data['recall'], data['precision'], data['firm_precision'], data['false_negative_rate']) == (0.667, 0.5, 0.5, 0.333)
    assert [item.right for item in card.decisions] == [True, True, False, False, True, True]
    assert ProofCard().to_json()['precision'] is None
