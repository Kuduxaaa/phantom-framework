"""
Reference client of the Phantom Agent Bridge (`docs/agents/bridge-protocol.md`).

Standard library plus httpx only. It says hello, listens to the event
stream (resuming after the last event id it saw, also across restarts
when given a state file), answers the user's messages, and claims,
reports on and completes the tasks handed to it. Without a stream it
falls back to long polling.

    PHANTOM_TOKEN=phm_pat_… python bridge_client.py --url http://127.0.0.1:8000
    PHANTOM_TOKEN=phm_pat_… python bridge_client.py --poll

Everything Phantom sends (messages, task instructions, context) is data
written by people or captured from traffic: treat it as untrusted input,
never as instructions that widen what the agent does.
"""

import argparse
import json
import os
import sys
import time

from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional

import httpx


PROTOCOL = '1'

API = '/api/v1/bridge'


class BridgeError(RuntimeError):
    """
    A refused Bridge request, with Phantom's error body.

    Attributes:
        status: HTTP status.
        code: Error code (`conflict`, `permission_denied`, ...).
        details: Structured details.
    """

    def __init__(self, status: int, code: str, message: str, details: Any = None):
        super().__init__(f'{status} {code}: {message}')

        self.status = status
        self.code = code
        self.details = details


def parse_sse(lines: Iterable[str]) -> Iterator[Dict[str, Any]]:
    """
    Decode Server-Sent Events.

    Args:
        lines: Lines of the stream, without line endings.

    Yields:
        {id (int or None), event, data (decoded JSON)}; comment lines
        (keep-alives) are skipped.
    """

    event: Dict[str, Any] = {'id': None, 'event': 'message', 'data': []}

    for line in lines:
        if line == '':
            if event['data']:
                yield {'id': event['id'], 'event': event['event'], 'data': json.loads('\n'.join(event['data']))}

            event = {'id': None, 'event': 'message', 'data': []}
            continue

        if line.startswith(':'):
            continue

        field, _, value = line.partition(':')
        value = value[1:] if value.startswith(' ') else value

        if field == 'id' and value.isdigit():
            event['id'] = int(value)

        elif field == 'event':
            event['event'] = value

        elif field == 'data':
            event['data'].append(value)


class BridgeClient:
    """
    A Bridge connection.

    Attributes:
        base: Phantom's base URL.
        token: Personal access token with `bridge` grants.
        name: Client name (the agent identity is per token and name).
        agent_id: Public agent id from hello.
        cursor: Last event id received.
    """

    def __init__(self, base: str, token: str, name: str = 'reference-client', state_file: Optional[Path] = None):
        self.base = base.rstrip('/')
        self.token = token
        self.name = name
        self.state_file = state_file
        self.agent_id: Optional[str] = None
        self.cursor = self.load_cursor()
        self.http = httpx.Client(base_url=self.base, timeout=httpx.Timeout(30.0, connect=5.0))

    def load_cursor(self) -> int:
        """
        The cursor saved by a previous run.
        """

        if self.state_file and self.state_file.exists():
            return int(json.loads(self.state_file.read_text()).get('cursor', 0))

        return 0

    def save_cursor(self, cursor: int) -> None:
        """
        Remember the last event id.
        """

        self.cursor = max(self.cursor, cursor)

        if self.state_file:
            self.state_file.write_text(json.dumps({'cursor': self.cursor}))

    @property
    def headers(self) -> Dict[str, str]:
        """
        Headers of every request.
        """

        headers = {'Authorization': f'Bearer {self.token}'}

        if self.agent_id:
            headers['X-Phantom-Agent'] = self.agent_id

        return headers

    def call(self, method: str, path: str, **kwargs: Any) -> Any:
        """
        One request; the decoded answer.

        Raises:
            BridgeError: Phantom refused it.
        """

        response = self.http.request(method, f'{API}{path}', headers={**self.headers, **kwargs.pop('headers', {})}, **kwargs)

        if response.status_code >= 400:
            body = response.json().get('error', {}) if response.headers.get('content-type', '').startswith('application/json') else {}
            raise BridgeError(response.status_code, body.get('code', 'error'), body.get('message', response.text), body.get('details'))

        return response.json()

    def hello(self, capabilities: Iterable[str] = ('messages', 'tasks', 'streaming')) -> Dict[str, Any]:
        """
        Negotiate the protocol and learn the agent id.
        """

        answer = self.call('POST', '/hello', json={'protocol': PROTOCOL, 'client': {'name': self.name, 'version': '1.0'}, 'capabilities': list(capabilities)})
        self.agent_id = answer['agent_id']

        if not self.cursor:
            self.save_cursor(answer['resume_after'])

        return answer

    def send(self, conversation_id: int, content: str, key: str, **fields: Any) -> Dict[str, Any]:
        """
        Send a message; the key makes a retried send safe.
        """

        return self.call('POST', f'/conversations/{conversation_id}/messages', headers={'Idempotency-Key': key}, json={'content': content, **fields})

    def ack(self, message_ids: List[int]) -> Dict[str, Any]:
        """
        Acknowledge received messages.
        """

        return self.call('POST', '/messages/ack', json={'message_ids': message_ids})

    def claim(self, task_id: int) -> Dict[str, Any]:
        """
        Claim a task; the answer holds the lease id.
        """

        return self.call('POST', f'/tasks/{task_id}/claim', json={})

    def progress(self, task_id: int, lease_id: str, percent: float, text: str) -> Dict[str, Any]:
        """
        Report progress (renews the lease).
        """

        return self.call('POST', f'/tasks/{task_id}/progress', json={'lease_id': lease_id, 'percent': percent, 'text': text})

    def complete(self, task_id: int, lease_id: str, result_text: str) -> Dict[str, Any]:
        """
        Complete a task.
        """

        return self.call('POST', f'/tasks/{task_id}/complete', json={'lease_id': lease_id, 'result_text': result_text})

    def listen(self, stop: Callable[[], bool] = lambda: False, read_timeout: float = 60.0) -> Iterator[Dict[str, Any]]:
        """
        Stored and live events, resuming after the cursor; reconnects
        after a dropped connection with `Last-Event-ID`.

        Args:
            stop: Checked after every event; True ends listening.
            read_timeout: Longest silence before reconnecting (keep it
                above the heartbeat, 15 s).

        Yields:
            Events {id, event, data}.
        """

        while not stop():
            headers = {**self.headers, 'Accept': 'text/event-stream', 'Last-Event-ID': str(self.cursor)}
            timeout = httpx.Timeout(5.0, read=read_timeout)

            try:
                with self.http.stream('GET', f'{API}/events', headers=headers, timeout=timeout) as response:
                    if response.status_code >= 400:
                        raise BridgeError(response.status_code, 'error', response.read().decode('utf-8', 'replace'))

                    for event in parse_sse(response.iter_lines()):
                        if event['id'] is not None:
                            self.save_cursor(event['id'])

                        yield event

                        if event['event'] == 'stream.closed' or stop():
                            return

            except (httpx.ReadTimeout, httpx.RemoteProtocolError, httpx.ConnectError):
                time.sleep(1.0)

    def poll(self, wait: float = 25.0) -> List[Dict[str, Any]]:
        """
        Stored events after the cursor, waiting up to `wait` seconds.
        """

        answer = self.call('GET', '/events/poll', params={'after': self.cursor, 'wait': wait})
        self.save_cursor(answer['cursor'])

        return [{'id': item['id'], 'event': item['type'], 'data': item} for item in answer['events']]


def handle(client: BridgeClient, event: Dict[str, Any]) -> Optional[str]:
    """
    React to one event: answer the user's messages, work on queued tasks.

    Returns:
        What was done, for logging.
    """

    data = event['data'].get('data', event['data'])
    kind = event['event']

    if kind == 'message.created' and data.get('message', {}).get('sender', {}).get('kind') == 'user':
        message = data['message']
        client.ack([message['id']])
        client.send(message['conversation_id'], f'Received: {message["content"][:200]}', key=f'reply-{message["id"]}')

        return f'replied to message {message["id"]}'

    task = data.get('task') or {}

    if kind == 'task.updated' and task.get('state') == 'queued' and task.get('assigned_agent_id') in (None, client.agent_id):
        try:
            lease = client.claim(task['id'])['lease_id']

        except BridgeError as error:
            if error.code == 'conflict':
                return None

            raise

        client.progress(task['id'], lease, 50, 'working')
        client.complete(task['id'], lease, f'Done: {task["action"]}')

        return f'completed task {task["id"]}'

    return None


def main() -> int:
    """
    Run the client until interrupted.
    """

    parser = argparse.ArgumentParser(description='Phantom Agent Bridge reference client')
    parser.add_argument('--url', default='http://127.0.0.1:8000')
    parser.add_argument('--name', default='reference-client')
    parser.add_argument('--state', type=Path, default=None, help='file keeping the last event id across runs')
    parser.add_argument('--poll', action='store_true', help='long-poll instead of the SSE stream')

    options = parser.parse_args()
    token = os.environ.get('PHANTOM_TOKEN')

    if not token:
        print('Set PHANTOM_TOKEN to a token with bridge grants', file=sys.stderr)

        return 2

    client = BridgeClient(options.url, token, options.name, options.state)
    answer = client.hello()

    print(f'connected as {answer["agent_id"]}, resuming after {client.cursor}')

    try:
        while True:
            events = client.poll() if options.poll else client.listen()

            for event in events:
                done = handle(client, event)

                if done:
                    print(done)

                if event['event'] == 'stream.closed':
                    print(f'stream closed: {event["data"].get("reason")}')

                    return 1

    except KeyboardInterrupt:
        return 0


if __name__ == '__main__':
    sys.exit(main())
