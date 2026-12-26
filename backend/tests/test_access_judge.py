"""
The judgement of an access check: taking sign-in out of a request,
recognising the owner, reading a body as facts, and the verdict and row
state that follow.
"""

import json

import pytest

from app.core.access.content import Answer, read_content
from app.core.access.credentials import credentials_of, matching_owner, sign_in_key, without_credentials
from app.core.access.judge import SIGNED_OUT, judge, row_facts, row_state
from app.core.sessions.profile import ProfileValues


def answer(status, body, content_type='application/json'):
    """
    An answer with a JSON (or given) body.
    """

    text = body if isinstance(body, (str, bytes)) else json.dumps(body)
    data = text.encode() if isinstance(text, str) else text

    return Answer(status=status, headers=[('content-type', content_type)], body=data, size=len(data))


def profile(headers=(), cookies=()):
    """
    A profile from header and cookie pairs.
    """

    from app.core.sessions.profile import JarCookie

    return ProfileValues(
        headers = [(name, value) for name, value in headers],
        cookies = [JarCookie(name=name, value=value, domain='app.test', path='/', host_only=True) for name, value in cookies],
    )


class TestCredentials:
    def test_strips_cookie_and_authorization_keeps_protection(self):
        headers = [('Host', 'app.test'), ('Authorization', 'Bearer abc'), ('Cookie', 'session=secret; cf_clearance=keep'), ('Accept', 'text/html')]
        kept = dict(without_credentials(headers, ['x-api-key']))

        assert 'Authorization' not in kept
        assert kept['Cookie'] == 'cf_clearance=keep'
        assert kept['Accept'] == 'text/html'

    def test_recognises_the_owner_by_matching_session(self):
        headers = [('Cookie', 'session=alice-long-token; _ga=shared')]
        sign_in = credentials_of(headers)
        accounts = {
            'p1': profile(cookies=[('session', 'alice-long-token')]),
            'p2': profile(cookies=[('session', 'bob-long-token')]),
        }

        assert matching_owner(sign_in, accounts, 'app.test', '/') == 'p1'

    def test_shared_analytics_cookie_is_not_a_match(self):
        sign_in = credentials_of([('Cookie', '_ga=shared-value-only')])

        assert sign_in.empty
        assert sign_in_key(sign_in) is None


class TestContent:
    def test_owner_differs_when_identity_field_changes(self):
        owner = read_content(answer(200, {'id': 11, 'email': 'alice@example.com', 'amount': 42}))
        other = read_content(answer(200, {'id': 12, 'email': 'bob@example.com', 'amount': 99}))
        verdict = judge(answer(200, {}), owner, answer(200, {}), other)

        assert verdict.verdict == 'different'
        assert verdict.reason == 'other_person'

    def test_same_body_is_exposed_data(self):
        body = {'invoice': 'INV-1', 'owner': 'alice@example.com', 'amount': 4210.75}
        owner = read_content(answer(200, body))
        other = read_content(answer(200, body))

        assert judge(answer(200, body), owner, answer(200, body), other).verdict == 'same'

    def test_volatile_fields_do_not_cause_a_difference(self):
        first = {'invoice': 'INV-1', 'amount': 10, 'server_time': '2024-01-01T00:00:00Z', 'request_id': 'a'}
        second = {'invoice': 'INV-1', 'amount': 10, 'server_time': '2024-06-06T12:00:00Z', 'request_id': 'z'}
        owner = read_content(answer(200, first))
        other = read_content(answer(200, second))

        assert judge(answer(200, first), owner, answer(200, second), other).verdict == 'same'


class TestVerdicts:
    def test_unauthenticated_is_refused(self):
        owner = read_content(answer(200, {'a': 1}))
        result = judge(answer(200, {'a': 1}), owner, answer(401, {'error': 'unauthenticated'}), read_content(answer(401, {'error': 'x'})))

        assert result.verdict == 'refused'
        assert result.reason == 'not_signed_in'

    def test_two_hundred_error_body_is_a_refusal(self):
        owner = read_content(answer(200, {'invoice': 'INV-1', 'amount': 10}))
        denied = answer(200, {'error': 'access denied'})

        assert judge(answer(200, {}), owner, denied, read_content(denied)).verdict == 'refused'

    def test_server_error_is_failed(self):
        owner = read_content(answer(200, {'a': 1}))

        assert judge(answer(200, {}), owner, answer(500, {}), read_content(answer(500, {}))).verdict == 'failed'


class TestRowState:
    def facts(self, **over):
        base = dict(specific=True, personal=True, signed_in=True, object_ref=True, admin=False, url_token=False, unsafe=False)
        base.update(over)

        return base

    def test_other_account_same_is_exposed(self):
        cells = {'p1': {'verdict': 'owner'}, 'p2': {'verdict': 'same', 'reason': 'exact'}, SIGNED_OUT: {'verdict': 'refused'}}
        state = row_state(self.facts(), cells, 'p1', [], False)

        assert state == 'exposed'

    def test_trusted_account_does_not_raise_alarm(self):
        cells = {'p1': {'verdict': 'owner'}, 'p2': {'verdict': 'same'}, SIGNED_OUT: {'verdict': 'refused'}}

        assert row_state(self.facts(), cells, 'p1', ['p2'], False) == 'protected'

    def test_public_when_signed_out_gets_it_and_nothing_personal(self):
        cells = {'p1': {'verdict': 'same'}, SIGNED_OUT: {'verdict': 'same'}}

        assert row_state(self.facts(personal=False, signed_in=False, specific=False), cells, 'p1', [], False) == 'public'

    def test_personal_served_signed_out_is_open(self):
        cells = {'p1': {'verdict': 'owner'}, SIGNED_OUT: {'verdict': 'same'}}

        assert row_state(self.facts(), cells, 'p1', [], False) == 'open'

    def test_expected_marks_a_row_quiet(self):
        cells = {'p1': {'verdict': 'owner'}, 'p2': {'verdict': 'same'}, SIGNED_OUT: {'verdict': 'refused'}}

        assert row_state(self.facts(), cells, 'p1', [], True) == 'expected'

    def test_no_baseline_is_unclear(self):
        cells = {'p1': {'verdict': 'owner'}, 'p2': {'verdict': 'same'}}

        assert row_state(self.facts(), cells, 'p1', [], False, comparable=False) == 'unclear'


def test_an_unknown_owner_is_not_reported_as_a_leak():
    """
    The only account that got the data may be the one that captured it.
    """

    facts = {'specific': True, 'signed_in': True, 'unsafe': False}
    one = {'p1': {'verdict': 'same'}, 'p2': {'verdict': 'refused'}}
    two = {'p1': {'verdict': 'same'}, 'p2': {'verdict': 'same'}}

    assert row_state(facts, one, None, [], False) == 'unclear'
    assert row_state(facts, two, None, [], False) == 'exposed'


@pytest.mark.parametrize('path, personal', [('/login', False), ('/account', True)])
def test_a_sign_in_page_holds_nobodys_data(path, personal):
    """
    An address printed on a sign-in form is nobody's data; the same on an
    account page with a password field is.
    """

    page = read_content(answer(200, b'<form>alice@shop.test<input type="password"></form>', 'text/html'))

    assert row_facts('GET', path, None, page, True).personal is personal


class TestSignInPages:
    """
    A sign-in form printed on the site's front page shows its example
    addresses to everybody; elsewhere the form in a header excuses nothing.
    """

    BODY = '<input value="dana@app.test"><input type="password"><p>Demo: dana@app.test</p>'

    @pytest.mark.parametrize('path, personal', [('/', False), ('/index.html', False), ('/login', False), ('/customers', True), ('/admin', True)])
    def test_only_the_way_in_is_excused(self, path, personal):
        page = read_content(answer(200, self.BODY, 'text/html'))

        assert page.login_form and page.personal
        assert row_facts('GET', path, None, page, True).personal is personal
