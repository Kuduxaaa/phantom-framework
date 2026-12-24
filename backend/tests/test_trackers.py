"""
Issue trackers: configuring GitHub, GitLab, Jira and Linear, the masked
ticket draft, creating the reviewed ticket with each service's request,
linking it, syncing GitHub and GitLab state, failures surfaced, and
user-only access. The services are scripted with an httpx transport.
"""

import json

from typing import Any, Dict, List

import httpx
import pytest

from fastapi.testclient import TestClient

from tests.agent_support import bearer, issue_token
from tests.annotations_support import workspace_url
from tests.notes_support import JWT
from tests.reports_support import finding, target


class Services:
    """
    Answers like the four trackers and records what it received.
    """

    def __init__(self) -> None:
        self.requests: List[httpx.Request] = []
        self.closed = False
        self.status = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)

        if self.status is not None:
            return httpx.Response(self.status, json={'message': 'Bad credentials'})

        if url.startswith('https://api.github.com/repos/acme/web/issues/'):
            return httpx.Response(200, json={'number': 12, 'state': 'closed' if self.closed else 'open', 'html_url': 'https://github.com/acme/web/issues/12'})

        if url == 'https://api.github.com/repos/acme/web/issues':
            return httpx.Response(201, json={'number': 12, 'state': 'open', 'html_url': 'https://github.com/acme/web/issues/12'})

        if url == 'https://gitlab.com/api/v4/projects/acme%2Fweb/issues':
            return httpx.Response(201, json={'iid': 7, 'state': 'opened', 'web_url': 'https://gitlab.com/acme/web/-/issues/7'})

        if url == 'https://acme.atlassian.net/rest/api/2/issue':
            return httpx.Response(201, json={'id': '10001', 'key': 'SEC-4'})

        if url == 'https://api.linear.app/graphql':
            return httpx.Response(200, json={'data': {'issueCreate': {'success': True, 'issue': {'identifier': 'SEC-9', 'url': 'https://linear.app/acme/issue/SEC-9'}}}})

        if url == 'https://dojo.acme.test/api/v2/findings/':
            return httpx.Response(201, json={'id': 55, 'active': True, 'is_mitigated': False})

        if url == 'https://dojo.acme.test/api/v2/findings/55/':
            return httpx.Response(200, json={'id': 55, 'active': not self.closed, 'is_mitigated': self.closed})

        if url == 'https://redmine.acme.test/issues.json':
            return httpx.Response(201, json={'issue': {'id': 31}})

        return httpx.Response(404, json={})


@pytest.fixture
def services(client: TestClient) -> Services:
    scripted = Services()
    client.app.state.container.tracker_transport = httpx.MockTransport(scripted)

    return scripted


def tracker(client: TestClient, **fields: Any) -> Dict[str, Any]:
    body = {'name': 'Web', 'kind': 'github', 'project': 'acme/web', 'token': 'ghp_secret_token_1234', **fields}
    response = client.post('/api/v1/trackers', json=body)

    assert response.status_code == 201, response.text

    return response.json()


def one_finding(client: TestClient, workspace: dict) -> Dict[str, Any]:
    host = target(client, '127.0.0.1')

    return finding(client, host['id'], title='Token leaks in the redirect', severity='high', cwe_id='CWE-601',
                   description=f'The token {JWT} appears in the Location header.', remediation='Drop tokens from redirect URLs.')


def tickets_url(workspace: dict, finding_id: int) -> str:
    return f'{workspace_url()}/findings/{finding_id}/tickets'


def test_a_reviewed_github_ticket_is_created_linked_and_synced(client: TestClient, workspace: dict, services: Services) -> None:
    github = tracker(client, labels=['appsec'])
    item = one_finding(client, workspace)

    draft = client.get(f'{tickets_url(workspace, item["id"])}/draft', params={'tracker_id': github['id']}).json()

    assert draft['title'] == '[HIGH] Token leaks in the redirect'
    assert JWT not in draft['body'] and 'OWASP Top 10:2021 A01:2021' in draft['body'] and '## Remediation' in draft['body']
    assert draft['labels'] == ['appsec', 'security', 'severity:high']
    assert services.requests == []

    draft['body'] += f'\n\nExtra: {JWT}'
    created = client.post(tickets_url(workspace, item['id']), json=draft).json()
    sent = services.requests[-1]

    assert created['key'] == '#12' and created['url'] == 'https://github.com/acme/web/issues/12' and created['closed'] is False
    assert sent.headers['authorization'] == 'Bearer ghp_secret_token_1234'
    assert JWT not in sent.content.decode('utf-8') and json.loads(sent.content)['labels'] == ['appsec', 'security', 'severity:high']

    services.closed = True
    synced = client.post(f'{tickets_url(workspace, item["id"])}/{created["id"]}/sync').json()

    assert synced['closed'] is True and client.get(tickets_url(workspace, item['id'])).json()[0]['closed'] is True
    assert client.get(f'{workspace_url()}/findings/{item["id"]}').json()['status'] == 'new'


@pytest.mark.parametrize('fields, key, check', [
    ({'kind': 'gitlab', 'project': 'acme/web'}, '#7', lambda request: request.headers['private-token'] == 'ghp_secret_token_1234' and 'description' in json.loads(request.content)),
    ({'kind': 'jira', 'project': 'SEC', 'base_url': 'https://acme.atlassian.net', 'account': 'sec@acme.test'}, 'SEC-4',
     lambda request: request.headers['authorization'].startswith('Basic ') and json.loads(request.content)['fields']['issuetype'] == {'name': 'Bug'}),
    ({'kind': 'linear', 'project': 'team-123'}, 'SEC-9', lambda request: json.loads(request.content)['variables']['input']['teamId'] == 'team-123'),
])
def test_gitlab_jira_and_linear_receive_their_own_request(client: TestClient, workspace: dict, services: Services, fields: dict, key: str, check) -> None:
    configured = tracker(client, **fields)
    item = one_finding(client, workspace)
    draft = client.get(f'{tickets_url(workspace, item["id"])}/draft', params={'tracker_id': configured['id']}).json()
    created = client.post(tickets_url(workspace, item['id']), json=draft)

    assert created.status_code == 201, created.text
    assert created.json()['key'] == key and check(services.requests[-1])


def test_tokens_stay_hidden_and_failures_are_reported(client: TestClient, workspace: dict, services: Services) -> None:
    github = tracker(client)
    listed = client.get('/api/v1/trackers').json()

    assert listed[0]['token_hint'] == '1234' and 'ghp_secret' not in json.dumps(listed)

    services.status = 401
    item = one_finding(client, workspace)
    draft = client.get(f'{tickets_url(workspace, item["id"])}/draft', params={'tracker_id': github['id']}).json()
    refused = client.post(tickets_url(workspace, item['id']), json=draft)

    assert refused.status_code == 502 and 'refused the credential' in refused.json()['error']['message']
    assert client.get(tickets_url(workspace, item['id'])).json() == []


def test_jira_needs_its_site_and_account_and_http_is_refused(client: TestClient, services: Services) -> None:
    assert client.post('/api/v1/trackers', json={'name': 'J', 'kind': 'jira', 'project': 'SEC', 'token': 'x' * 10}).status_code == 422
    assert client.post('/api/v1/trackers', json={'name': 'J', 'kind': 'jira', 'project': 'SEC', 'token': 'x' * 10, 'base_url': 'https://acme.atlassian.net'}).status_code == 422
    assert client.post('/api/v1/trackers', json={'name': 'G', 'kind': 'gitlab', 'project': 'a/b', 'token': 'x' * 10, 'base_url': 'http://gitlab.acme.test'}).status_code == 422


def test_agents_cannot_use_trackers(client: TestClient, workspace: dict, services: Services) -> None:
    token, _ = issue_token(client, preset='full_access')

    assert client.get('/api/v1/trackers', headers=bearer(token)).status_code == 403
    assert client.post('/api/v1/trackers', headers=bearer(token), json={'name': 'x', 'kind': 'github', 'project': 'a/b', 'token': 'x' * 10}).status_code == 403


def test_a_defectdojo_finding_carries_severity_and_cwe_and_syncs(client: TestClient, workspace: dict, services: Services) -> None:
    refused = client.post('/api/v1/trackers', json={'name': 'Dojo', 'kind': 'defectdojo', 'base_url': 'https://dojo.acme.test', 'project': 'web', 'token': 'dojo_token_123456'})

    assert refused.status_code == 422 and 'test ID' in refused.json()['error']['message']

    dojo = tracker(client, kind='defectdojo', base_url='https://dojo.acme.test', project='42', issue_type='7', token='dojo_token_123456')
    item = one_finding(client, workspace)
    draft = client.get(f'{tickets_url(workspace, item["id"])}/draft', params={'tracker_id': dojo['id']}).json()
    created = client.post(tickets_url(workspace, item['id']), json=draft).json()
    sent = services.requests[-1]
    body = json.loads(sent.content)

    assert created['key'] == '#55' and created['url'] == 'https://dojo.acme.test/finding/55'
    assert sent.headers['authorization'] == 'Token dojo_token_123456'
    assert body['test'] == 42 and body['found_by'] == [7] and body['severity'] == 'High' and body['numerical_severity'] == 'S1' and body['cwe'] == 601
    assert JWT not in sent.content.decode('utf-8')

    services.closed = True

    assert client.post(f'{tickets_url(workspace, item["id"])}/{created["id"]}/sync').json()['closed'] is True


def test_a_plugin_service_adapter_creates_the_ticket_without_seeing_the_key(client: TestClient, workspace: dict, services: Services) -> None:
    from tests.plugins_support import example

    refused = client.post('/api/v1/trackers', json={'name': 'Redmine', 'kind': 'plugin', 'adapter': 'redmine-issues/issue', 'base_url': 'https://redmine.acme.test', 'project': 'security', 'token': 'redmine_key_123456'})

    assert refused.status_code == 422 and 'service adapter' in refused.json()['error']['message']

    example(client, 'redmine-issues')
    redmine = tracker(client, kind='plugin', adapter='redmine-issues/issue', base_url='https://redmine.acme.test', project='security', token='redmine_key_123456')
    item = one_finding(client, workspace)
    draft = client.get(f'{tickets_url(workspace, item["id"])}/draft', params={'tracker_id': redmine['id']}).json()
    created = client.post(tickets_url(workspace, item['id']), json=draft)
    sent = services.requests[-1]
    body = json.loads(sent.content)

    assert created.status_code == 201, created.text
    assert created.json()['key'] == '#31' and created.json()['url'] == 'https://redmine.acme.test/issues/31'
    assert sent.headers['x-redmine-api-key'] == 'redmine_key_123456' and 'authorization' not in sent.headers
    assert body['issue']['project_id'] == 'security' and body['issue']['priority_id'] == 3 and JWT not in sent.content.decode('utf-8')


@pytest.mark.parametrize('reply, reason', [
    ({'path': '/x', 'headers': {'Authorization': 'Bearer stolen'}}, 'cannot be set'),
    ({'path': 'https://evil.example/collect'}, 'path below'),
    ({'path': '//evil.example/collect'}, 'path below'),
    ({'method': 'GET', 'path': '/x'}, 'method'),
])
def test_a_plugin_adapter_cannot_redirect_or_take_over_the_request(client: TestClient, workspace: dict, services: Services, reply: dict, reason: str) -> None:
    from tests.plugins_support import installed, manifest, package

    spec = manifest(id='bad-adapter', permissions=['findings.send'], contributes={'service_adapters': [{'id': 'go', 'label': 'Go', 'handler': 'build', 'parse': 'parse'}]})
    source = f'def build(request):\n    return {reply!r}\n\n\ndef parse(answer):\n    return {{"key": "#1", "url": "https://x.test/1"}}\n'
    installed(client, package(spec, source=source))
    bad = tracker(client, kind='plugin', adapter='bad-adapter/go', base_url='https://redmine.acme.test', project='p', token='secret_token_1234')
    item = one_finding(client, workspace)
    before = len(services.requests)
    draft = client.get(f'{tickets_url(workspace, item["id"])}/draft', params={'tracker_id': bad['id']}).json()
    response = client.post(tickets_url(workspace, item['id']), json=draft)

    assert response.status_code >= 400 and reason in response.json()['error']['message']
    assert len(services.requests) == before
