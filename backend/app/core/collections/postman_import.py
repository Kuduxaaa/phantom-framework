"""
A Postman Collection (v2.1, and the v2.0 shape, which is the same past
`info`/`item`) as request definitions: one per request item, folders
read recursively, named by their folder path. A `{{name}}` in a URL,
header or body is replaced by the collection's own top-level
`variable` list when it names one; anything else is left as written,
since an external Postman environment is not read.
"""

import json
import re

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.core.exceptions import InvalidValueError
from app.schemas.collections import ItemInput


MAX_REQUESTS = 500

MAX_DOCUMENT_BYTES = 10_000_000

VARIABLE = re.compile(r'\{\{([^{}]+)\}\}')


def load(content: str) -> Dict[str, Any]:
    """
    Raises:
        InvalidValueError: Too large, not JSON, or not a collection.
    """

    if len(content.encode('utf-8', 'surrogatepass')) > MAX_DOCUMENT_BYTES:
        raise InvalidValueError(f'A collection is at most {MAX_DOCUMENT_BYTES} bytes', details={'limit': MAX_DOCUMENT_BYTES})

    try:
        data = json.loads(content)
    except ValueError as error:
        raise InvalidValueError(f'Not valid JSON: {str(error).splitlines()[0][:160]}') from error

    if not isinstance(data, dict) or not isinstance(data.get('item'), list) or not isinstance(data.get('info'), dict):
        raise InvalidValueError('Not a Postman collection (no "info" object or "item" list)')

    return data


def variables(document: Dict[str, Any]) -> Dict[str, str]:
    """
    The collection's own top-level variables, by name.
    """

    found: Dict[str, str] = {}

    for row in document.get('variable') or []:
        if isinstance(row, dict) and isinstance(row.get('key'), str) and row.get('value') is not None:
            found[row['key']] = str(row['value'])

    return found


def substitute(text: str, values: Dict[str, str]) -> str:
    return VARIABLE.sub(lambda match: values.get(match.group(1).strip(), match.group(0)), text)


def active(rows: Any) -> List[Dict[str, Any]]:
    """
    Header, query or form rows that are dictionaries and not disabled.
    """

    return [row for row in (rows or []) if isinstance(row, dict) and not row.get('disabled')]


def url_parts(url: Any, values: Dict[str, str]) -> Tuple[str, str, Optional[int], str, str]:
    """
    `(scheme, host, port, path, query)` of a request's `url`, a string
    or a Postman URL object.

    Raises:
        InvalidValueError: Not an absolute http(s) URL.
    """

    if isinstance(url, str):
        raw = url
    elif isinstance(url, dict) and isinstance(url.get('raw'), str):
        raw = url['raw']
    elif isinstance(url, dict):
        protocol = url.get('protocol') or 'https'
        host = '.'.join(str(part) for part in url['host']) if isinstance(url.get('host'), list) else str(url.get('host') or '')
        port = f":{url['port']}" if url.get('port') else ''
        path = '/'.join(str(part) for part in url['path']) if isinstance(url.get('path'), list) else str(url.get('path') or '')
        raw = f'{protocol}://{host}{port}/{path}'
    else:
        raise InvalidValueError('A request has no url')

    parsed = urlsplit(substitute(raw, values))

    if parsed.scheme not in ('http', 'https') or not parsed.hostname:
        raise InvalidValueError(f'Not an absolute http(s) url: {raw[:200]}')

    extra_query = active(url.get('query')) if isinstance(url, dict) else []
    query = '&'.join(f'{row["key"]}={row.get("value", "")}' for row in extra_query if row.get('key'))

    return parsed.scheme, parsed.hostname, parsed.port, parsed.path or '/', parsed.query or query


def body_text(body: Any, values: Dict[str, str]) -> Tuple[str, Optional[str]]:
    """
    `(text, content_type)` of a request body, empty text when there is
    none, or the mode is one this reads nothing from (`file`, `none`).
    """

    if not isinstance(body, dict):
        return '', None

    mode = body.get('mode')

    if mode == 'raw':
        language = (((body.get('options') or {}).get('raw') or {}).get('language')) if isinstance(body.get('options'), dict) else None
        content_type = {'json': 'application/json', 'xml': 'application/xml', 'html': 'text/html'}.get(language, 'text/plain')

        return substitute(str(body.get('raw') or ''), values), content_type

    if mode == 'urlencoded':
        return '&'.join(f'{row["key"]}={row.get("value", "")}' for row in active(body.get('urlencoded')) if row.get('key')), 'application/x-www-form-urlencoded'

    if mode == 'graphql':
        graphql = body.get('graphql') or {}

        return json.dumps({'query': graphql.get('query', ''), 'variables': graphql.get('variables') or {}}), 'application/json'

    return '', None


def raw_request(method: str, path: str, query: str, host: str, port: Optional[int], headers: List[Dict[str, Any]], values: Dict[str, str], body: str, content_type: Optional[str]) -> str:
    target = f'{path}?{query}' if query else path
    host_header = f'{host}:{port}' if port else host
    lines = [f'{method.upper()} {target} HTTP/1.1', f'Host: {host_header}']
    lines.extend(f'{row["key"]}: {substitute(str(row.get("value", "")), values)}' for row in headers if row.get('key'))

    if body and content_type and not any(row.get('key', '').lower() == 'content-type' for row in headers):
        lines.append(f'Content-Type: {content_type}')

    return '\r\n'.join(lines) + '\r\n\r\n' + body


def flatten(items: Any, prefix: str = '') -> List[Tuple[str, Dict[str, Any]]]:
    """
    `(name, request)` of every request item, folders read recursively
    and named by their folder path (`Auth / Login`).
    """

    found: List[Tuple[str, Dict[str, Any]]] = []

    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue

        name = str(item.get('name') or 'Untitled')[:200]

        if isinstance(item.get('item'), list):
            found.extend(flatten(item['item'], f'{prefix}{name} / '))
        elif 'request' in item:
            request = item['request'] if isinstance(item['request'], dict) else {'method': 'GET', 'url': item['request']}
            found.append((f'{prefix}{name}', request))

    return found


def collection_items(content: str) -> List[ItemInput]:
    """
    A request definition for every request item of a Postman collection.

    Raises:
        InvalidValueError: Not a collection, a request's url is not an
            absolute http(s) one, or there are more than
            `MAX_REQUESTS` requests.
    """

    document = load(content)
    values = variables(document)
    requests = flatten(document['item'])

    if len(requests) > MAX_REQUESTS:
        raise InvalidValueError(f'At most {MAX_REQUESTS} requests per import', details={'limit': MAX_REQUESTS})

    items: List[ItemInput] = []

    for name, request in requests:
        method = str(request.get('method') or 'GET')
        scheme, host, port, path, query = url_parts(request.get('url'), values)
        headers = active(request.get('header'))
        body, content_type = body_text(request.get('body'), values)

        items.append(ItemInput(
            name   = name[:255],
            raw    = raw_request(method, path, query, host, port, headers, values, body, content_type),
            scheme = scheme,
            host   = host,
            port   = port,
        ))

    return items
