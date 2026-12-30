"""
Being asked in the comments of a Linear issue
(`docs/design/integrations.md`). Linear runs on this machine and the model
is scripted; everything between them is real.
"""

import asyncio

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi.testclient import TestClient

from tests.integration_support import KEY, ROOT, FakeServices, connect, questions, running_services, settled, state  # noqa: F401
from tests.provider_support import install, wait_for
from tests.reports_support import finding, target
from tests.test_integrations_slack import says


def comment(id: str = 'c1', body: str = '@Phantom why should this be our next fix?', team: str = 'team-1', key: str = 'SEC-42', workspace: str = 'acme', **fields: Any) -> dict:
    return {
        'id':        id,
        'body':      body,
        'createdAt': (datetime.now(timezone.utc) - timedelta(seconds=fields.pop('age', 0))).isoformat().replace('+00:00', 'Z'),
        'user':      {'id': 'u1', 'name': 'Dana', 'app': False},
        'parent':    None,
        'issue':     {'id': 'i1', 'identifier': key, 'previousIdentifiers': [], 'title': 'Review access', 'url': f'https://linear.app/{workspace}/issue/{key}/x', 'team': {'id': team}},
        **fields,
    }


def issue_of(client: TestClient) -> dict:
    found = finding(client, target(client, '127.0.0.1')['id'], title='Missing access check', severity='critical')
    client.post(f'{ROOT}/linear/issues', json={'finding_id': found['id'], 'team_id': 'team-1', 'title': 'x', 'description': 'y'})

    return found


def test_a_comment_is_answered_with_the_finding_of_its_issue(client: TestClient, workspace: dict, services: FakeServices) -> None:
    model = install(client, [])
    connect(client, 'linear')
    found = issue_of(client)
    model.rounds = [says(f'Anyone can read orders [[finding:{found["id"]}]].')]
    services.comments = [comment()]
    row = settled(client, 'linear')[0]
    reply = services.replies()[0]

    assert f'made from finding {found["id"]}' in model.requests[0].messages[0].text
    assert (reply['issueId'], reply['parentId']) == ('i1', 'c1')
    assert reply['body'].startswith('**Phantom:** Anyone can read orders')
    assert '> **Missing access check**' in reply['body']
    assert (row['asker'], row['place_name']) == ('Dana', 'Security (SEC)')


def test_a_comment_is_answered_once_in_its_thread(client: TestClient, workspace: dict, services: FakeServices) -> None:
    services.viewer_is_app = True
    install(client, [says('Yes.')])
    connect(client, 'linear')
    services.comments = [comment(parent={'id': 'root'})]
    settled(client, 'linear')
    client.portal.call(asyncio.sleep, 0.5)

    assert [(reply['parentId'], reply['body']) for reply in services.replies()] == [('root', 'Yes.')]


def test_apps_old_comments_and_other_teams_are_left_alone(client: TestClient, workspace: dict, services: FakeServices) -> None:
    model = install(client, [])
    connect(client, 'linear')
    services.comments = [
        comment('c1', user={'id': 'a', 'name': 'Bot', 'app': True}),
        comment('c2', user=None),
        comment('c3', age=900),
        comment('c4', team='team-2'),
        comment('c5', body='mail me@phantom.test'),
        comment('c6', body='**Phantom:** ask @phantom again'),
    ]
    client.portal.call(asyncio.sleep, 0.6)

    assert (questions(client, 'linear'), services.replies(), model.requests) == ([], [], [])


def test_the_same_key_in_another_workspace_is_not_the_finding(client: TestClient, workspace: dict, services: FakeServices) -> None:
    model = install(client, [says('I do not know.')])
    connect(client, 'linear')
    issue_of(client)
    services.comments = [comment(workspace='other')]
    settled(client, 'linear')

    assert 'was not made from a finding' in model.requests[0].messages[0].text


def test_a_moment_too_many_requests_is_waited_out(client: TestClient, workspace: dict, services: FakeServices) -> None:
    services.slow_down = 1

    assert client.put(f'{ROOT}/linear', json={'api_key': KEY, 'confirm_sharing': True}).status_code == 200


def test_a_revoked_key_is_shown_as_the_problem(client: TestClient, workspace: dict, services: FakeServices, monkeypatch) -> None:
    connect(client, 'linear')
    monkeypatch.setattr('tests.integration_support.KEY', 'lin_api_another')
    wait_for(lambda: state(client, 'linear')['state'] == 'error')

    assert (state(client, 'linear')['error'], state(client, 'linear')['error_code']) == ('Linear refused the key', 'token_rejected')


def test_an_issue_closed_in_linear_is_closed_on_its_finding(client: TestClient, workspace: dict, services: FakeServices) -> None:
    connect(client, 'linear')
    found = issue_of(client)
    closed = {'number': 42, 'identifier': 'SEC-42', 'completedAt': '2026-12-30T00:00:00Z', 'canceledAt': None}

    def ticket() -> dict:
        return client.get(f'/api/v1/findings/{found["id"]}/tickets').json()[0]

    services.issues = [{**closed, 'url': 'https://linear.app/other/issue/SEC-42/x'}]
    client.portal.call(asyncio.sleep, 0.4)
    before = ticket()['closed']
    services.issues = [{**closed, 'url': 'https://linear.app/acme/issue/SEC-42/x'}]
    wait_for(lambda: ticket()['closed'])
    services.issues = [{**services.issues[0], 'completedAt': None}]
    wait_for(lambda: not ticket()['closed'])

    assert before is False
