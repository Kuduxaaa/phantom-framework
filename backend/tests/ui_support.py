"""
Helpers for the agent interface control tests: a window that shares
context over the real WebSocket, and a tool call that runs while the
test answers in that window.
"""

import json
import threading

from typing import Any, Callable, Dict, Optional

from fastapi.testclient import TestClient

from tests.agent_support import issue_token
from tests.test_mcp import rpc


def call(client: TestClient, token: str, name: str, /, **arguments: Any) -> Dict[str, Any]:
    """
    Call a tool with a token; the decoded result or error.
    """

    result = rpc(client, 'tools/call', {'name': name, 'arguments': arguments}, token=token).json()['result']

    return json.loads(result['content'][0]['text'])


def refused(client: TestClient, token: str, name: str, /, **arguments: Any) -> bool:
    """
    Whether a call was refused: an error result, or arguments the MCP
    layer rejected before the tool ran.
    """

    result = rpc(client, 'tools/call', {'name': name, 'arguments': arguments}, token=token).json()['result']
    text = result['content'][0]['text']

    return bool(result.get('isError')) or 'error' in json.loads(text)


def mcp_agent(client: TestClient, preset: Optional[str] = 'research_assistant', grants: Optional[Dict[str, list]] = None, name: str = 'ui-agent') -> tuple:
    """
    A token used over MCP and the public id of its agent.
    """

    plaintext, _token = issue_token(client, name, preset=None if grants else preset, grants=grants)
    inbox = call(client, plaintext, 'bridge_inbox')

    return plaintext, inbox['agent_id']


def share_window(socket, window: str = 'w1', module: str = 'notes') -> None:
    """
    Publish a window's context on a connection and wait for its ack.
    """

    socket.receive_json()
    socket.send_json({'op': 'subscribe'})
    socket.send_json({'op': 'context', 'window': window, 'version': 1, 'replace': {'module': module, 'page': module}})

    while socket.receive_json()['type'] != 'context.ack':
        continue


def next_action(socket) -> Dict[str, Any]:
    """
    The next `ui.action` the connection receives.
    """

    while True:
        message = socket.receive_json()

        if message['type'] == 'ui.action':
            return message


def answered(client: TestClient, token: str, name: str, socket, reply: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]], **arguments: Any) -> tuple:
    """
    Call a tool in a thread while the window answers its action.

    Args:
        reply: Builds the `ui.ack` frame from the action, or None to
            leave the action unanswered.

    Returns:
        (the action received, the tool result).
    """

    result: Dict[str, Any] = {}
    worker = threading.Thread(target=lambda: result.update(call(client, token, name, **arguments)))

    worker.start()

    action = next_action(socket)

    if reply is not None:
        socket.send_json(reply(action))

    worker.join(15)

    return action, result


def ack(status: str = 'done', **detail: Any) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """
    A window answer with a status and detail.
    """

    return lambda action: {'op': 'ui.ack', 'action_id': action['data']['action_id'], 'status': status, 'detail': detail}
