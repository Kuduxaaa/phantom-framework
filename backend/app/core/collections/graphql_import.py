"""
A GraphQL introspection result as request definitions for a
collection: one per query or mutation root field, a single raw POST to
the endpoint the import names, with a minimal selection set and a
placeholder for every argument the field requires. A field whose
return type cannot be reduced to one that needs no further selection
within a few levels is left out rather than sent as a query that
would not validate. Subscriptions are left out entirely: they run over
a different transport, not a plain request to send from here.
"""

import json

from typing import Any, Dict, List, Optional, Set

from app.core.assets.values import split_url
from app.core.exceptions import InvalidValueError
from app.schemas.collections import ItemInput


MAX_OPERATIONS = 500
"""Kept equal to a collection's own `MAX_ITEMS`, so an import is never
refused for a reason the researcher cannot see in the error."""

MAX_DOCUMENT_BYTES = 10_000_000

MAX_SELECTION_DEPTH = 4
"""Deep enough for almost any real field; shallow enough that a type
with no scalar reachable from it is given up on quickly."""

SCALAR_PLACEHOLDERS = {'Int': '0', 'Float': '0.0', 'Boolean': 'false', 'ID': '""', 'String': '""'}

ROOTS = (('queryType', 'query'), ('mutationType', 'mutation'))


def load_schema(content: str) -> Dict[str, Any]:
    """
    The `__schema` of an introspection result, `{"data": {...}}` or the
    schema itself.

    Raises:
        ValueError: Not valid JSON, or not an introspection result.
    """

    try:
        document = json.loads(content)
    except json.JSONDecodeError as error:
        raise ValueError(f'Not valid JSON: {error.msg}') from error

    schema = ((document.get('data') or {}).get('__schema') if isinstance(document, dict) else None) or (document.get('__schema') if isinstance(document, dict) else None)

    if not isinstance(schema, dict) or not isinstance(schema.get('types'), list):
        raise ValueError('Not a GraphQL introspection result (no "__schema" with "types")')

    return schema


def named_type(ref: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """
    Peels `NON_NULL` and `LIST` wrappers down to the named type a type
    reference points to; None when it never reaches one.
    """

    while isinstance(ref, dict) and ref.get('kind') in ('NON_NULL', 'LIST') and isinstance(ref.get('ofType'), dict):
        ref = ref['ofType']

    return ref if isinstance(ref, dict) and ref.get('name') else None


def placeholder_value(ref: Dict[str, Any], types: Dict[str, Dict[str, Any]]) -> str:
    """
    A literal GraphQL value for an argument of this type: an empty
    list for one, the base scalar's placeholder, the first name of an
    enum, or an empty object for anything else (an input object, or a
    custom scalar this does not know by name).
    """

    if ref.get('kind') == 'NON_NULL' and isinstance(ref.get('ofType'), dict):
        return placeholder_value(ref['ofType'], types)

    if ref.get('kind') == 'LIST':
        return '[]'

    base = named_type(ref)
    name = base.get('name') if base else None
    kind = (types.get(name) or {}).get('kind') if name else None

    if name in SCALAR_PLACEHOLDERS:
        return SCALAR_PLACEHOLDERS[name]

    if kind == 'ENUM':
        value = next((item.get('name') for item in (types[name].get('enumValues') or []) if isinstance(item, dict) and item.get('name')), None)

        return value or '""'

    if kind == 'SCALAR':
        return '""'

    return '{}'


def leaf_selection(type_name: str, types: Dict[str, Dict[str, Any]], seen: Set[str], depth: int) -> Optional[str]:
    """
    A minimal selection set for an object or interface type: one
    field, itself a scalar or enum when one is there, else one level
    deeper into the first field that reaches one.

    None past `MAX_SELECTION_DEPTH`, for a type already open above it
    (a cycle), or when nothing reachable from it is a scalar or enum
    at all (a union with no simple answer, among others).
    """

    if depth > MAX_SELECTION_DEPTH or type_name in seen:
        return None

    fields = [field for field in (types.get(type_name) or {}).get('fields') or [] if isinstance(field, dict) and field.get('name')]

    if not fields:
        return None

    seen = {*seen, type_name}

    for field in fields:
        base = named_type(field.get('type'))
        kind = (types.get(base['name']) or {}).get('kind') if base else None

        if kind in ('SCALAR', 'ENUM'):
            return field['name']

    for field in fields:
        base = named_type(field.get('type'))
        inner = leaf_selection(base['name'], types, seen, depth + 1) if base else None

        if inner:
            return f'{field["name"]} {{ {inner} }}'

    return None


def required_arguments(field: Dict[str, Any], types: Dict[str, Dict[str, Any]]) -> List[str]:
    """
    `name: value` for every argument with no default that must be
    given, each a placeholder for its own type.
    """

    found = []

    for arg in field.get('args') or []:
        if not isinstance(arg, dict) or not arg.get('name'):
            continue

        ref = arg.get('type') or {}

        if ref.get('kind') == 'NON_NULL' and arg.get('defaultValue') is None:
            found.append(f'{arg["name"]}: {placeholder_value(ref, types)}')

    return found


def operation_text(keyword: str, field: Dict[str, Any], types: Dict[str, Dict[str, Any]]) -> Optional[str]:
    """
    `query { field(arg: value) { inner } }` for one root field, or
    None when its return type needs a selection `leaf_selection`
    cannot build.
    """

    name = field.get('name')

    if not name:
        return None

    arguments = required_arguments(field, types)
    call = f'{name}({", ".join(arguments)})' if arguments else name
    base = named_type(field.get('type'))
    kind = (types.get(base['name']) or {}).get('kind') if base else None

    if kind not in ('OBJECT', 'INTERFACE', 'UNION'):
        return f'{keyword} {{ {call} }}'

    inner = leaf_selection(base['name'], types, set(), 1)

    return f'{keyword} {{ {call} {{ {inner} }} }}' if inner else None


def raw_request(target: str, host: str, query: str) -> str:
    """
    A request definition's raw HTTP/1.1 text: a POST with a JSON body
    carrying the query, nothing of it inlined as a variable.
    """

    body = json.dumps({'query': query})

    return '\r\n'.join([f'POST {target} HTTP/1.1', f'Host: {host}', 'Content-Type: application/json']) + '\r\n\r\n' + body


def collection_items(content: str, base_url: str) -> List[ItemInput]:
    """
    Request definitions for every query and mutation root field of a
    GraphQL introspection result, in schema order.

    Args:
        content: The introspection result, `{"data": {"__schema": ...}}`
            or the schema itself, as JSON.
        base_url: The GraphQL endpoint; never read from the document,
            which an introspection result never carries.

    Raises:
        InvalidValueError: The document is too large, not an
            introspection result, has no endpoint URL, or has more
            than `MAX_OPERATIONS` operations with a usable selection.
    """

    if len(content.encode('utf-8', 'surrogatepass')) > MAX_DOCUMENT_BYTES:
        raise InvalidValueError(f'A description is at most {MAX_DOCUMENT_BYTES} bytes', details={'limit': MAX_DOCUMENT_BYTES})

    try:
        schema = load_schema(content)

        if not base_url:
            raise ValueError('Give the GraphQL endpoint URL as base_url')

        scheme, host, port, path, _query = split_url(base_url)

    except ValueError as error:
        raise InvalidValueError(str(error)) from error

    types = {item['name']: item for item in schema['types'] if isinstance(item, dict) and item.get('name')}
    target = path or '/'
    items: List[ItemInput] = []

    for root_kind, keyword in ROOTS:
        root_name = (schema.get(root_kind) or {}).get('name')
        fields = (types.get(root_name) or {}).get('fields') or [] if root_name else []

        for field in fields:
            if not isinstance(field, dict):
                continue

            text = operation_text(keyword, field, types)

            if text is None:
                continue

            if len(items) >= MAX_OPERATIONS:
                raise InvalidValueError(f'At most {MAX_OPERATIONS} operations per import', details={'limit': MAX_OPERATIONS})

            items.append(ItemInput(name=str(field.get('name') or keyword)[:255], raw=raw_request(target, host, text), scheme=scheme, host=host, port=port))

    return items
