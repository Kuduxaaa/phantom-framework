"""
What a page driven by an agent may send, which steps wait for the user,
and what proves that injected code ran.
"""

import json

import pytest

from app.core.browser.guard import decide, graphql_read, ran_payload, risk_of
from app.core.scope import ScopePolicy


POLICY = ScopePolicy.from_rules({'in': ['shop.test'], 'out': []})


@pytest.mark.parametrize('method, url, kind, changes, allowed, held', [
    ('GET', 'https://shop.test/', 'Document', False, True, False),
    ('GET', 'https://cdn.example/app.js', 'Script', False, True, False),
    ('GET', 'https://evil.example/', 'Document', True, False, False),
    ('POST', 'https://shop.test/orders', 'XHR', False, False, True),
    ('POST', 'https://shop.test/orders', 'XHR', True, True, False),
    ('DELETE', 'https://shop.test/orders/1', 'Fetch', False, False, True),
    ('POST', 'https://collect.example/x', 'Ping', True, False, False),
    ('GET', 'file:///etc/passwd', 'Document', True, False, False),
    ('GET', 'data:image/png;base64,AA', 'Image', False, True, False),
])
def test_requests_of_a_driven_page(method, url, kind, changes, allowed, held) -> None:
    verdict = decide(POLICY, method, url, kind, None, changes)

    assert (verdict.allowed, verdict.held) == (allowed, held)


def test_a_graphql_query_is_a_read_and_a_mutation_is_not() -> None:
    assert graphql_read(json.dumps({'query': 'query Me { me { id } }'}))
    assert graphql_read(json.dumps({'query': '{ search(text: "mutation") { id } }'}))
    assert not graphql_read(json.dumps({'query': 'mutation { pay }'}))
    assert not graphql_read(json.dumps([{'query': '{ me { id } }'}, {'query': 'query A { a } mutation B { b }'}]))
    assert not graphql_read(json.dumps({'query': 'DELETE FROM x'})) and not graphql_read('a=1') and not graphql_read('[]')
    assert decide(POLICY, 'POST', 'https://shop.test/graphql', 'Fetch', '{"query":"{me{id}}"}', False).allowed


def test_steps_that_wait_for_the_user() -> None:
    assert risk_of({'name': 'Search', 'submits': True, 'method': 'GET', 'action': 'https://shop.test/search'}) is None
    assert risk_of({'name': 'Next', 'submits': True, 'method': 'POST', 'action': 'https://shop.test/save'})
    assert risk_of({'name': 'Delete account'}) and risk_of({'name': 'Place order'}) and risk_of({'name': 'Sign out'})
    assert risk_of({'name': 'x', 'href': 'https://shop.test/users/delete?id=4'}) and risk_of({'name': 'x', 'href': 'https://shop.test/log-out'})
    assert risk_of({'name': 'Orders', 'href': 'https://shop.test/orders'}) is None
    assert risk_of({'name': 'Email', 'method': 'POST', 'action': 'https://shop.test/login'}, 'Enter')
    assert risk_of({'name': 'Email', 'method': 'POST'}, 'Tab') is None


def test_only_text_from_the_address_proves_that_code_ran() -> None:
    assert ran_payload('https://shop.test/?q=%3Cscript%3Ealert(%27ph7%27)%3C/script%3E', ['Welcome!', 'ph7']) == 'ph7'
    assert ran_payload('https://shop.test/?q=x', ['Welcome!', ' ']) is None
