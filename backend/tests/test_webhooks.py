"""
Outgoing webhooks against a real local receiver: subscription and workspace
filters, the signature and its replay window, masked payloads, retries
with backoff, redelivery with the same id, ping, URL checks, and that
agents cannot manage them.
"""

import asyncio
import json
import socket
import threading
import time

from email import message_from_string
from email.policy import default

from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, Iterator, List

import pytest

from fastapi.testclient import TestClient

from app.core.webhooks import SIGNATURE_HEADER, verify
from tests.agent_support import bearer, issue_token
from tests.notes_support import JWT
from tests.provider_support import wait_for
from tests.reports_support import finding, target


API = '/api/v1/webhooks'


class Receiver:
    """
    A local HTTP server recording what it receives; `status` is the code
    it answers with.
    """

    def __init__(self) -> None:
        self.received: List[Dict[str, Any]] = []
        self.status = 200
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
                owner.received.append({'headers': dict(self.headers), 'body': body})
                self.send_response(owner.status)
                self.end_headers()

            def log_message(self, *args: Any) -> None:
                return

        self.server = HTTPServer(('127.0.0.1', 0), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}/hook?source=phantom'
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def receiver() -> Iterator[Receiver]:
    server = Receiver()

    yield server

    server.close()


def create(client: TestClient, receiver: Receiver, **fields: Any) -> Dict[str, Any]:
    body = {'name': 'Tracker', 'url': receiver.url, 'events': ['finding.created'], 'local_confirmed': True, **fields}
    response = client.post(API, json=body)

    assert response.status_code == 201, response.text

    return response.json()


def deliveries(client: TestClient, webhook_id: int) -> List[Dict[str, Any]]:
    return client.get(f'{API}/{webhook_id}/deliveries').json()


def test_a_subscribed_event_arrives_signed_and_masked(client: TestClient, receiver: Receiver) -> None:
    """
    A new finding reaches the receiver once, signed over the exact body,
    with credentials masked; the delivery log shows it delivered.
    """

    created = create(client, receiver)
    secret = created['secret']
    owner = target(client, 'app.lab.test')

    assert secret.startswith('whsec_') and 'secret' not in client.get(API).json()[0]

    finding(client, owner['id'], title='Token in URL', description=f'Authorization: Bearer {JWT}')

    wait_for(lambda: receiver.received, timeout=15)
    request = receiver.received[0]
    body = json.loads(request['body'])

    assert request['headers']['Phantom-Event'] == 'finding.created'
    assert verify(secret, request['headers'][SIGNATURE_HEADER], request['body'])
    assert not verify(secret, request['headers'][SIGNATURE_HEADER], request['body'] + b' ')
    assert not verify('whsec_wrong', request['headers'][SIGNATURE_HEADER], request['body'])
    assert body['type'] == 'finding.created' and body['id'] == request['headers']['Phantom-Delivery']
    assert JWT not in request['body'].decode('utf-8')

    log = wait_for(lambda: [row for row in deliveries(client, created['webhook']['id']) if row['status'] == 'delivered'])

    assert log[0]['response_code'] == 200 and log[0]['attempts'] == 1


def test_the_signature_expires_so_old_deliveries_cannot_be_replayed() -> None:
    """
    A valid signature older than five minutes is refused.
    """

    from app.core.webhooks import signature

    body = b'{"id":"1"}'
    header = signature('whsec_x', 1_000_000, body)

    assert verify('whsec_x', header, body, now=1_000_100)
    assert not verify('whsec_x', header, body, now=1_000_000 + 301)
    assert not verify('whsec_x', 'nonsense', body)


def test_only_subscribed_events_are_sent(client: TestClient, receiver: Receiver) -> None:
    """
    A webhook ignores events it does not subscribe to; a disabled one sends nothing.
    """

    hook = create(client, receiver)['webhook']

    finding(client, target(client, 'app.chosen.test')['id'], title='Here')

    wait_for(lambda: receiver.received, timeout=15)
    time.sleep(1)

    assert [json.loads(item['body'])['type'] for item in receiver.received] == ['finding.created']

    client.patch(f'{API}/{hook["id"]}', json={'enabled': False})
    finding(client, target(client, 'app2.chosen.test')['id'], title='While off')
    time.sleep(1.5)

    assert len(receiver.received) == 1


def test_failures_are_retried_with_backoff_and_can_be_redelivered(client: TestClient, receiver: Receiver) -> None:
    """
    A 500 leaves the delivery pending with the next attempt a minute
    later; redelivering sends it now with the same id.
    """

    receiver.status = 500
    hook = create(client, receiver)['webhook']

    assert client.post(f'{API}/{hook["id"]}/ping').status_code == 202

    failed = wait_for(lambda: [row for row in deliveries(client, hook['id']) if row['attempts'] == 1], timeout=15)[0]
    delay = datetime.fromisoformat(failed['next_attempt_at'].replace('Z', '+00:00')) - datetime.fromisoformat(failed['created_at'].replace('Z', '+00:00'))

    assert failed['status'] == 'pending' and failed['error'] == 'answered 500' and failed['response_code'] == 500
    assert 50 <= delay.total_seconds() <= 70

    receiver.status = 204
    client.post(f'{API}/{hook["id"]}/deliveries/{failed["id"]}/redeliver')

    done = wait_for(lambda: [row for row in deliveries(client, hook['id']) if row['status'] == 'delivered'], timeout=15)[0]
    ids = {item['headers']['Phantom-Delivery'] for item in receiver.received}

    assert done['attempts'] == 2 and ids == {failed['delivery_id']}
    assert client.get(API).json()[0]['delivered'] == 1


@pytest.mark.parametrize('url, confirmed, reason', [
    ('http://hooks.example.com/x', False, 'https'),
    ('https://169.254.169.254/latest', False, ''),
    ('http://127.0.0.1:9/hook', False, 'Confirm'),
    ('https://example.com/x#frag', False, 'fragment'),
])
def test_unsafe_urls_are_refused(client: TestClient, url: str, confirmed: bool, reason: str) -> None:
    response = client.post(API, json={'name': 'x', 'url': url, 'events': ['finding.created'], 'local_confirmed': confirmed})

    assert response.status_code == 422, response.text
    assert reason in response.json()['error']['message']


def test_unknown_events_are_refused_and_the_list_is_published(client: TestClient, receiver: Receiver) -> None:
    response = client.post(API, json={'name': 'x', 'url': receiver.url, 'events': ['proxy.flow'], 'local_confirmed': True})
    events = {item['type'] for item in client.get(f'{API}/events').json()}

    assert response.status_code == 422 and 'proxy.flow' in response.json()['error']['message']
    assert {'finding.created', 'scan.completed', 'report.updated'} <= events and 'proxy.flow' not in events


def test_rotation_changes_the_secret_and_agents_are_refused(client: TestClient, receiver: Receiver) -> None:
    created = create(client, receiver)
    rotated = client.post(f'{API}/{created["webhook"]["id"]}/rotate').json()
    token, _ = issue_token(client, preset='full_access')

    assert rotated['secret'] != created['secret'] and rotated['secret'].startswith('whsec_')
    assert client.get(API, headers=bearer(token)).status_code == 403
    assert client.post(API, headers=bearer(token), json={'name': 'x', 'url': 'https://example.com/h', 'events': ['finding.created']}).status_code == 403
    assert client.delete(f'{API}/{created["webhook"]["id"]}').status_code == 204
    assert client.get(API).json() == []


def test_a_chat_webhook_posts_one_masked_line(client: TestClient, receiver: Receiver) -> None:
    """
    A Slack-format webhook posts {"text": ...} with the event, the workspace
    and the finding, credentials masked; Discord uses "content".
    """

    from app.core.webhooks import body_for

    create(client, receiver, format='slack')
    finding(client, target(client, 'app.lab.test')['id'], title=f'Token {JWT} in URL', severity='high')

    wait_for(lambda: receiver.received, timeout=15)
    body = json.loads(receiver.received[0]['body'])

    assert list(body) == ['text'] and body['text'].startswith('Phantom · finding.created: Token ')
    assert '(severity high' in body['text'] and JWT not in body['text']
    assert body_for('discord', {'type': 'ping', 'data': {}}) == {'content': 'Phantom · ping'}
    assert client.get(API).json()[0]['format'] == 'slack'


def test_an_email_webhook_sends_one_masked_message(client: TestClient) -> None:
    """
    An email webhook to a confirmed local SMTP server sends the event as
    one message with its line as the subject and the masked payload.
    """

    from tests.smtp_support import Mailbox

    mailbox = Mailbox()

    try:
        refused = client.post(API, json={'name': 'Mail', 'url': f'smtp://127.0.0.1:{mailbox.port}', 'format': 'email', 'events': ['finding.created'], 'email_to': ['sec@acme.test']})

        assert refused.status_code == 422 and 'Confirm' in refused.json()['error']['message']

        created = client.post(API, json={'name': 'Mail', 'url': f'smtp://127.0.0.1:{mailbox.port}', 'format': 'email', 'events': ['finding.created'], 'email_to': ['sec@acme.test'], 'local_confirmed': True})

        assert created.status_code == 201, created.text
        assert created.json()['webhook']['email_to'] == ['sec@acme.test']
        finding(client, target(client, 'app.lab.test')['id'], title=f'Token {JWT} leaks', severity='high')

        wait_for(lambda: mailbox.messages, timeout=15)
        mail = mailbox.messages[0]

        parsed = message_from_string(mail['data'], policy=default)

        assert mail['to'] == ['sec@acme.test'] and parsed['Subject'].startswith('Phantom · finding.created: Token')
        assert parsed['X-Phantom-Event'] == 'finding.created'
        assert JWT not in parsed.get_content() and '"type": "finding.created"' in parsed.get_content()

        log = wait_for(lambda: [row for row in deliveries(client, created.json()['webhook']['id']) if row['status'] == 'delivered'])

        assert log[0]['attempts'] == 1

    finally:
        mailbox.close()


def test_email_webhooks_need_recipients_and_an_smtp_address(client: TestClient) -> None:
    no_one = client.post(API, json={'name': 'Mail', 'url': 'smtps://smtp.example.com', 'format': 'email', 'events': ['finding.created'], 'email_to': []})
    http = client.post(API, json={'name': 'Mail', 'url': 'https://smtp.example.com', 'format': 'email', 'events': ['finding.created'], 'email_to': ['a@b.test']})

    assert no_one.status_code == 422 and 'recipient' in no_one.json()['error']['message']
    assert http.status_code == 422 and 'smtps://' in http.json()['error']['message']


def test_a_splunk_webhook_sends_a_collector_event_with_its_token(client: TestClient, receiver: Receiver) -> None:
    """
    A Splunk webhook posts an HTTP Event Collector event wrapping the
    masked payload, with the token in the Splunk authorization scheme.
    """

    missing = client.post(API, json={'name': 'Splunk', 'url': receiver.url, 'format': 'splunk', 'events': ['finding.created'], 'local_confirmed': True})

    assert missing.status_code == 422 and 'token' in missing.json()['error']['message']

    created = create(client, receiver, format='splunk', auth_token='hec-token-1234')

    assert 'hec-token' not in json.dumps(created['webhook'])
    finding(client, target(client, 'app.lab.test')['id'], title=f'Token {JWT} leaks', severity='high')

    wait_for(lambda: receiver.received, timeout=15)
    request = receiver.received[0]
    body = json.loads(request['body'])

    assert request['headers']['Authorization'] == 'Splunk hec-token-1234'
    assert body['sourcetype'] == 'phantom:event' and body['source'] == 'phantom' and isinstance(body['time'], float)
    assert body['event']['type'] == 'finding.created' and JWT not in request['body'].decode('utf-8')

    changed = client.patch(f'{API}/{created["webhook"]["id"]}', json={'format': 'phantom'})

    assert changed.status_code == 422


def test_a_delivery_that_cannot_be_sent_does_not_hold_the_others(client: TestClient, receiver: Receiver, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A host that no longer resolves is a failed attempt with a retry; the
    webhook behind it gets its event.
    """

    resolve = asyncio.BaseEventLoop.getaddrinfo

    async def offline(loop: Any, host: Any, port: Any, **options: Any) -> Any:
        if host == 'gone.invalid':
            raise socket.gaierror(11001, 'getaddrinfo failed')

        return await resolve(loop, host, port, **options)

    monkeypatch.setattr(asyncio.BaseEventLoop, 'getaddrinfo', offline)

    dead = client.post(API, json={'name': 'Dead', 'url': 'https://gone.invalid/hook', 'events': ['finding.created']})

    assert dead.status_code == 201, dead.text

    alive = create(client, receiver)['webhook']
    finding(client, target(client, 'app.lab.test')['id'], title='Both should hear')

    wait_for(lambda: [row for row in deliveries(client, alive['id']) if row['status'] == 'delivered'], timeout=15)

    failed = deliveries(client, dead.json()['webhook']['id'])[0]

    assert failed['status'] == 'pending' and failed['attempts'] == 1 and 'did not resolve' in failed['error']


def test_a_subject_is_one_line() -> None:
    """
    A line break in a finding title cannot break or extend the headers.
    """

    from app.services.webhooks.email import message

    mail = message('a@b.test', ['c@d.test'], {'type': 'finding.created', 'id': '1', 'data': {'title': 'One\r\nBcc: x@evil.test'}})

    assert '\n' not in mail['Subject'] and mail['Bcc'] is None
