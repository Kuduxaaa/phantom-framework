"""
Reading public pages and searching the web: what may be asked, and what of
an answer reaches the agent. No request leaves the test.
"""

from typing import Callable, List

import httpx
import pytest

from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.services import web_service
from tests.test_mcp import tool, tool_error
from tests.test_sandbox import scope


PAGE = '<html><head><title>An  advisory</title><script>var a = "</p>"</script></head><body><h1>CVE</h1><p>Fixed in <b>2.1</b>, see <a href="/notes">the notes</a>.</p><ul><li>one</li></ul></body></html>'


@pytest.fixture
def web(monkeypatch) -> Callable:
    """
    Answer the requests that pass the checks from a function.
    """

    asked: List[httpx.Request] = []

    def install(answer: Callable) -> List[httpx.Request]:
        def handler(request: httpx.Request) -> httpx.Response:
            asked.append(request)

            return answer(request)

        monkeypatch.setattr(web_service, 'guarded_client', lambda *_args: httpx.AsyncClient(transport=httpx.MockTransport(handler)))

        return asked

    return install


def test_a_page_is_read_as_text(client: TestClient, web: Callable) -> None:
    web(lambda request: httpx.Response(200, html=PAGE))

    page = tool(client, 'web_fetch', url='https://docs.example.org/cve')

    assert page['title'] == 'An advisory' and page['status'] == 200 and not page['truncated']
    assert page['text'] == 'CVE\n\nFixed in 2.1, see the notes <https://docs.example.org/notes>.\n\n- one'


def test_a_long_page_comes_in_parts(client: TestClient, web: Callable) -> None:
    web(lambda request: httpx.Response(200, text='x' * 10_000 + 'end'))

    assert tool(client, 'web_fetch', url='https://a.example.org/')['truncated']
    assert tool(client, 'web_fetch', url='https://a.example.org/', offset=10_000)['text'] == 'end'


@pytest.mark.parametrize('url', ['http://a.example.org/', 'https://127.0.0.1/', 'https://169.254.169.254/latest', 'https://[::1]/', 'file:///etc/passwd', 'https://u:p@a.example.org/'])
def test_only_public_https_is_read(client: TestClient, web: Callable, url: str) -> None:
    asked = web(lambda request: httpx.Response(200, text='x'))

    assert tool_error(client, 'web_fetch', url=url)['code'] == 'egress_refused'
    assert asked == []


def test_a_target_is_not_read_here(client: TestClient, web: Callable) -> None:
    scope(client, ['*.lab.test'], ['secret.example.org'])
    asked = web(lambda request: httpx.Response(302, headers={'location': 'https://app.lab.test/admin'}))

    assert tool_error(client, 'web_fetch', url='https://app.lab.test/')['code'] == 'out_of_scope'
    assert tool_error(client, 'web_fetch', url='https://secret.example.org/')['code'] == 'out_of_scope'
    assert asked == []
    assert tool_error(client, 'web_fetch', url='https://elsewhere.example.org/')['code'] == 'out_of_scope'
    assert [str(request.url) for request in asked] == ['https://elsewhere.example.org/']


def test_a_target_is_not_read_here_while_the_scope_is_off(client: TestClient, web: Callable) -> None:
    scope(client, [], [], enabled=False)
    asked = web(lambda request: httpx.Response(200, text='x'))
    tool(client, 'target_create', identifier='lab.test')

    assert tool_error(client, 'web_fetch', url='https://app.lab.test/')['code'] == 'out_of_scope'
    assert asked == [] and tool(client, 'web_fetch', url='https://a.example.org/')['text'] == 'x'


def test_a_credential_does_not_leave(client: TestClient, web: Callable) -> None:
    asked = web(lambda request: httpx.Response(200, text='x'))
    token = 'gh' + 'p_' + 'a1B2c3D4e5' * 4

    assert tool_error(client, 'web_fetch', url=f'https://a.example.org/?t={token}')['code'] == 'invalid_value'
    assert tool_error(client, 'web_search', query=f'what is {token}')['code'] == 'invalid_value'
    assert asked == []


def test_nothing_is_read_during_the_emergency_stop(client: TestClient, web: Callable) -> None:
    asked = web(lambda request: httpx.Response(200, text='x'))
    client.app.state.container.safety.state = {'reason': 'test', 'since': 'now'}

    assert tool_error(client, 'web_fetch', url='https://a.example.org/')['code'] == 'engagement_halted'
    assert asked == []


def test_a_file_is_not_text(client: TestClient, web: Callable) -> None:
    web(lambda request: httpx.Response(200, content=b'\x00', headers={'content-type': 'application/zip'}))

    assert 'application/zip' in tool_error(client, 'web_fetch', url='https://a.example.org/x')['message']


def test_search_needs_a_service_and_uses_the_one_set_up(client: TestClient, web: Callable, monkeypatch) -> None:
    found = {'results': [{'title': 'A', 'url': 'https://a.example.org/', 'content': 'one\n two'}, {'title': 'B', 'url': 'javascript:x'}, 'x']}
    asked = web(lambda request: httpx.Response(200, json=found))
    settings = client.app.state.container.settings

    assert 'PHANTOM_SEARCH_URL' in tool_error(client, 'web_search', query='cve')['message']

    monkeypatch.setattr(settings, 'SEARCH_KEY', SecretStr('key'))

    assert tool(client, 'web_search', query='cve')['results'] == [{'title': 'A', 'url': 'https://a.example.org/', 'text': 'one two'}]

    monkeypatch.setattr(settings, 'SEARCH_URL', 'http://127.0.0.1:8888/')

    tool(client, 'web_search', query='a b')

    assert asked[0].headers['authorization'] == 'Bearer key' and asked[0].url.host == 'api.tavily.com'
    assert str(asked[1].url) == 'http://127.0.0.1:8888/search?q=a+b&format=json' and 'authorization' not in asked[1].headers
