"""
What an answer keeps when it leaves (`app.core.integrations.outgoing`), and
the addresses Phantom connects to.
"""

import asyncio
import re
import time

import pytest

from app.core.agents.egress import EgressRule
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import EgressRefusedError, ProviderFailedError
from app.core.integrations.outgoing import MAX_ANSWER, outgoing
from app.core.integrations.slack import SECTION_LIMIT, message
from app.services.integrations.clients import GuardedResolver, SlackClient, endpoint
from app.services.integrations.reading import READS


OUTSIDE = re.compile(r'!\[|\]\(')


@pytest.mark.parametrize('text', [
    '![x](https://evil.test/?d=1)',
    '![a][b]\n\n[b]: https://evil.test/x',
    '`unclosed ![x](https://evil.test/a) ``` ![y](https://evil.test/b)',
    '`` ` ![z](https://evil.test/c) ` ``',
    '\\` ![x](https://evil.test/a) `',
    'a ` b\n\n![x](https://evil.test/a) `',
    'x ``` a\n\n![i](https://evil.test/a) ```',
    '![![x](https://evil.test/a)](https://evil.test/b)',
    '<img src="https://evil.test/x">',
])
def test_no_image_or_link_survives(text: str) -> None:
    sent, _ = outgoing(text)

    assert OUTSIDE.search(sent) is None
    assert '<img' not in sent
    assert 'evil.test' not in re.sub(r'`[^`]*`', '', sent)


def test_words_and_code_stay() -> None:
    sent, findings = outgoing('See [the guide](https://a.test) and `x = 1` [[finding:7]], [[finding:7]], [[scan:2]]')

    assert sent == 'See the guide and `x = 1` finding #7, finding #7, scan #2'
    assert findings == [7]


@pytest.mark.parametrize('text', ['@@phantom again', '@phantom', '@channel', '@here look', '@@everyone'])
def test_nobody_is_called(text: str) -> None:
    assert '@' not in outgoing(text)[0]


@pytest.mark.parametrize('text', ['www.evil.test/?d=1', 'see evil.com/x?d=1', 'evil.co.uk:8080/x'])
def test_an_address_without_a_scheme_is_code(text: str) -> None:
    assert 'evil' not in re.sub(r'`[^`]*`', '', outgoing(text)[0])


def test_taking_an_image_out_does_not_join_a_credential() -> None:
    sent, _ = outgoing('Authorization: Bearer abcdefghijkl![](https://a.test)mnop1234567890')

    assert 'abcdefghijkl' not in sent and 'mnop1234567890' not in sent


@pytest.mark.parametrize(('text', 'secret'), [
    ('it sent Authorization: Bearer abcdefghijklmnop1234567890 there', 'abcdefghijklmnop1234567890'),
    ('use Bearer abcdefghijklmnop1234567890', 'abcdefghijklmnop1234567890'),
    ('with X-Api-Key: 9f8e7d6c5b4a39281706 set', '9f8e7d6c5b4a39281706'),
    ('the Cookie: theme=dark; sid=9f8e7d6c', 'sid=9f8e7d6c'),
    ('and `password: hunter2` works', 'hunter2'),
])
def test_a_credential_inside_a_sentence_is_masked(text: str, secret: str) -> None:
    assert secret not in outgoing(text)[0]


def test_talking_about_credentials_is_not_masked() -> None:
    text = 'Bearer authentication is missing. Token: required. The session cookie is not Secure.'

    assert outgoing(text)[0] == text


def test_a_hostile_answer_is_cleaned_quickly() -> None:
    started = time.perf_counter()

    for piece in ('`', '`a ', '![', '```\n', '[a](', '<img ', '[x]:', 'token:', 'a1', 'cookie:'):
        assert len(outgoing(piece * 50_000)[0]) <= MAX_ANSWER + 1

    assert time.perf_counter() - started < 5


def test_a_long_answer_fits_slack() -> None:
    blocks = message('<&> ' * 1_000, [])['blocks']

    assert blocks and all(len(block['text']['text']) <= SECTION_LIMIT for block in blocks)


def test_a_question_may_only_read_findings_targets_and_scans() -> None:
    assert {(resource, action) for resource, actions in READS.grants.items() for action in actions} == {(Resource.FINDINGS, Action.READ), (Resource.ENGAGEMENT, Action.READ)}


@pytest.mark.parametrize('url', ['wss://evil.test/link', 'wss://slack.com.evil.test/', 'ws://wss-primary.slack.com/', 'wss://evilslack.com/', ''])
def test_a_socket_address_that_is_not_slacks_is_refused(url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    client = SlackClient(endpoint('slack', frozenset()))

    async def call(*_arguments: object) -> dict:
        return {'ok': True, 'url': url}

    monkeypatch.setattr(client, 'call', call)

    with pytest.raises(ProviderFailedError):
        asyncio.run(client.socket_url('xapp-x'))


def test_a_socket_never_resolves_to_this_machine() -> None:
    with pytest.raises(EgressRefusedError):
        asyncio.run(GuardedResolver(EgressRule('remote')).resolve('localhost', 443))
