"""
Helpers shared by the HAR import and export tests.
"""

import json

from typing import Any, Dict, List, Optional, Tuple, Union

from fastapi.testclient import TestClient
from httpx import Response

from tests.annotations_support import workspace_url


SECRET = 'hunter2-very-secret'

TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'


def export(client: TestClient, **params: Any) -> Response:
    """
    Request a HAR export.
    """

    return client.get(f'{workspace_url()}/flows/export.har', params=params)


def exported(client: TestClient, **params: Any) -> Tuple[Response, Dict[str, Any]]:
    """
    A HAR export that must succeed, with its parsed document.
    """

    response = export(client, **params)

    assert response.status_code == 200, response.text

    return response, json.loads(response.content)


def upload(client: TestClient, content: Union[bytes, Dict[str, Any]], **params: Any) -> Response:
    """
    Upload a HAR file to the import route.
    """

    data = content if isinstance(content, bytes) else json.dumps(content).encode('utf-8')

    return client.post(
        f'{workspace_url()}/flows/import',
        params = params,
        files  = {'file': ('capture.har', data, 'application/json')},
    )


def imported(client: TestClient, content: Union[bytes, Dict[str, Any]], **params: Any) -> Dict[str, Any]:
    """
    An import that must succeed.
    """

    response = upload(client, content, **params)

    assert response.status_code == 200, response.text

    return response.json()


def har(*entries: Dict[str, Any]) -> Dict[str, Any]:
    """
    A HAR document with the given entries.
    """

    return {'log': {'version': '1.2', 'creator': {'name': 'pytest', 'version': '1'}, 'entries': list(entries)}}


def entry(
    url:      str = 'https://a.test/login?next=%2Fhome',
    method:   str = 'GET',
    status:   int = 200,
    started:  str = '2026-11-20T10:00:00.000Z',
    request:  Optional[Dict[str, Any]] = None,
    response: Optional[Dict[str, Any]] = None,
    **fields: Any,
) -> Dict[str, Any]:
    """
    One valid HAR entry; `request`, `response` and other fields override
    the defaults.
    """

    return {
        'startedDateTime': started,
        'time':            42,
        'request':         {
            'method':      method,
            'url':         url,
            'httpVersion': 'HTTP/1.1',
            'headers':     [{'name': 'Host', 'value': 'a.test'}, {'name': 'Accept', 'value': '*/*'}],
            'queryString': [],
            'cookies':     [],
            'headersSize': -1,
            'bodySize':    0,
            **(request or {}),
        },
        'response':        {
            'status':      status,
            'statusText':  'OK',
            'httpVersion': 'HTTP/1.1',
            'headers':     [{'name': 'Content-Type', 'value': 'text/plain'}],
            'content':     {'size': 5, 'mimeType': 'text/plain', 'text': 'hello'},
            'redirectURL': '',
            'headersSize': -1,
            'bodySize':    5,
            **(response or {}),
        },
        'cache':           {},
        'timings':         {'send': 0, 'wait': 42, 'receive': 0},
        **fields,
    }


def history(client: TestClient, ) -> List[Dict[str, Any]]:
    """
    Every flow summary of a workspace, newest first.
    """

    response = client.get(f'{workspace_url()}/flows', params={'limit': 1000})

    assert response.status_code == 200, response.text

    return response.json()


def detail(client: TestClient, flow_id: int) -> Dict[str, Any]:
    """
    One flow in detail.
    """

    response = client.get(f'{workspace_url()}/flows/{flow_id}')

    assert response.status_code == 200, response.text

    return response.json()


def set_export(client: TestClient, mode: str) -> None:
    """
    Set the export redaction policy as the user.
    """

    assert client.put('/api/v1/settings/redaction', json={'export': {'mode': mode}}).status_code == 200
