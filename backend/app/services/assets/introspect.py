"""
Active GraphQL introspection (`docs/guides/assets.md`, "GraphQL
introspection").

Sends the standard introspection query to one GraphQL endpoint through
the replay tool, so the request is scope-checked, admitted by the
workspace's engagement rules and recorded in history like any replay. When
the server answers with a schema, it is imported as a GraphQL inventory
(the API, its endpoint and its query, mutation and subscription names).
A server with introspection turned off says so in its answer, which is
returned as the reason.
"""

import base64
import json

from dataclasses import dataclass
from typing import Optional

from app.schemas.assets import ImportRequest, ImportResult
from app.schemas.proxy import FlowDetail, ReplayRequest


QUERY = (
    'query IntrospectionQuery { __schema { '
    'queryType { name } mutationType { name } subscriptionType { name } '
    'types { kind name description fields(includeDeprecated: true) { name description args { name type { kind name ofType { kind name ofType { kind name } } } } '
    'type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } '
    'inputFields { name type { kind name ofType { kind name } } } enumValues(includeDeprecated: true) { name } } } }'
)


@dataclass
class Introspection:
    """
    The outcome of one introspection.

    Attributes:
        flow: The recorded exchange.
        imported: The import of the schema, or None.
        reason: Why nothing was imported, or None.
    """

    flow:     FlowDetail
    imported: Optional[ImportResult]
    reason:   Optional[str]


def body_text(flow: FlowDetail) -> str:
    """
    The response body as text.
    """

    body = flow.response_body

    if body is None or not body.content:
        return ''

    if body.encoding == 'base64':
        return base64.b64decode(body.content).decode('utf-8', 'replace')

    return body.content


async def introspect(proxy, facade, url: str) -> Introspection:
    """
    Ask one endpoint for its schema and import it.

    Args:
        proxy: ProxyService (replay with scope and engagement checks).
        facade: Asset services of the request.
        url: The GraphQL endpoint.
    """

    flow = await proxy.replay(ReplayRequest(
        method  = 'POST',
        url     = url,
        headers = [('Content-Type', 'application/json'), ('Accept', 'application/json')],
        body    = json.dumps({'query': QUERY, 'operationName': 'IntrospectionQuery'}),
        timeout = 30,
    ))

    if flow.error:
        return Introspection(flow, None, flow.error)

    text = body_text(flow)

    try:
        document = json.loads(text)

    except ValueError:
        return Introspection(flow, None, f'The answer ({flow.status_code}) is not JSON')

    schema = (document.get('data') or {}).get('__schema') if isinstance(document, dict) else None

    if not schema:
        errors = document.get('errors') if isinstance(document, dict) else None
        message = errors[0].get('message') if isinstance(errors, list) and errors and isinstance(errors[0], dict) else None

        return Introspection(flow, None, message or f'No schema in the answer ({flow.status_code}); introspection may be turned off')

    imported = await facade.imports.run(ImportRequest(format='graphql', content=text, dry_run=False, base_url=url, review='discovered'))

    return Introspection(flow, imported, None)
