"""
An OpenAPI (3.x) or Swagger (2.0) description, JSON or YAML, as request
definitions for a collection: one per operation, raw HTTP/1.1 text with
a path, query and header parameter named as an empty value to fill in,
and a JSON body placeholder where the operation can carry one. Reuses
the Assets importer's document loading and base-URL rules
(`core/assets/imports/openapi.py`) so both read a description the same
way; everything past that differs, since a collection item is a raw
request to edit and send, not an inventory row.
"""

from typing import Any, Dict, List, Optional

from app.core.assets.imports.openapi import base_url, load
from app.core.assets.values import split_url
from app.core.exceptions import InvalidValueError
from app.schemas.collections import ItemInput


METHODS = ('get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace')

BODY_METHODS = ('post', 'put', 'patch')

MAX_OPERATIONS = 500
"""Kept equal to a collection's own `MAX_ITEMS`, so an import is never
refused for a reason the researcher cannot see in the error."""

MAX_DOCUMENT_BYTES = 10_000_000


def parameter_names(*groups: Any, where: str) -> List[str]:
    """
    Parameter names of a path and an operation, in `where` (`query` or
    `header`), each once.
    """

    names: List[str] = []

    for group in groups:
        for parameter in group if isinstance(group, list) else []:
            if not isinstance(parameter, dict) or parameter.get('in') != where:
                continue

            name = parameter.get('name')

            if name and str(name)[:128] not in names:
                names.append(str(name)[:128])

    return names


def operation_name(operation: Dict[str, Any], method: str, path: str) -> str:
    """
    The best name for an operation: its summary, else its id, else the
    method and path.
    """

    for key in ('summary', 'operationId'):
        value = operation.get(key)

        if isinstance(value, str) and value.strip():
            return value.strip()[:255]

    return f'{method.upper()} {path}'[:255]


def raw_request(method: str, target: str, host: str, query: List[str], headers: List[str], body: bool) -> str:
    """
    A request definition's raw HTTP/1.1 text: the request line, `Host`,
    an empty-value header per name in `headers`, a `Content-Type` and a
    `{}` placeholder body when `body`.
    """

    if query:
        target = f'{target}?' + '&'.join(f'{name}=' for name in query)

    lines = [f'{method.upper()} {target} HTTP/1.1', f'Host: {host}']
    lines.extend(f'{name}: ' for name in headers)

    if body:
        lines.append('Content-Type: application/json')

    return '\r\n'.join(lines) + '\r\n\r\n' + ('{}' if body else '')


def collection_items(content: str, given_base: Optional[str] = None) -> List[ItemInput]:
    """
    Request definitions for every operation of an OpenAPI or Swagger
    description, in document order.

    Args:
        content: The description, JSON or YAML.
        given_base: The base URL to use instead of the description's own.

    Raises:
        InvalidValueError: The description is too large, not a
            description, has no base URL, or has more than
            `MAX_OPERATIONS` operations.
    """

    if len(content.encode('utf-8', 'surrogatepass')) > MAX_DOCUMENT_BYTES:
        raise InvalidValueError(f'A description is at most {MAX_DOCUMENT_BYTES} bytes', details={'limit': MAX_DOCUMENT_BYTES})

    try:
        document = load(content)

        if not (document.get('openapi') or document.get('swagger')) or not isinstance(document.get('paths'), dict):
            raise ValueError('Not an OpenAPI or Swagger description (no "openapi"/"swagger" field or "paths")')

        scheme, host, port, base, _query = split_url(base_url(document, given_base))

    except ValueError as error:
        raise InvalidValueError(str(error)) from error

    prefix = base.rstrip('/')
    items: List[ItemInput] = []

    for path, item in document['paths'].items():
        if not isinstance(item, dict):
            continue

        for method in METHODS:
            operation = item.get(method)

            if not isinstance(operation, dict):
                continue

            if len(items) >= MAX_OPERATIONS:
                raise InvalidValueError(f'At most {MAX_OPERATIONS} operations per import', details={'limit': MAX_OPERATIONS})

            target = f'{prefix}/{str(path).lstrip("/")}'
            query = parameter_names(item.get('parameters'), operation.get('parameters'), where='query')
            headers = parameter_names(item.get('parameters'), operation.get('parameters'), where='header')
            body = method in BODY_METHODS and operation.get('requestBody') is not None

            items.append(ItemInput(
                name   = operation_name(operation, method, target),
                raw    = raw_request(method, target, host, query, headers, body),
                scheme = scheme,
                host   = host,
                port   = port,
            ))

    return items
