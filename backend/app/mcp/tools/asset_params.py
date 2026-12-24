"""
Parameters and redacted results shared by the asset tools.

Asset values, keys, attributes, custom fields, observation details and
relation labels pass through the MCP redaction policy: a URL path or
query value that carries a credential is masked unless the policy
reveals it.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

from app.core.assets.limits import MAX_SEARCH_CHARS
from app.core.redaction import redact_data, redact_text
from app.mcp.disclosure import Disclosure
from app.repositories import AssetFilter


AssetId = Annotated[int, Field(description='Asset id within the workspace (from asset_list or asset_search).')]

TypeName = Literal['domain', 'subdomain', 'ip', 'service', 'endpoint', 'parameter', 'api', 'technology', 'certificate', 'websocket', 'email', 'repository', 'cloud_resource']

Types = Annotated[Optional[List[TypeName]], Field(description='Only these asset types.', max_length=13)]

Reviews = Annotated[Optional[List[Literal['discovered', 'accepted', 'ignored']]], Field(description='Only these review states.', max_length=3)]

Scopes = Annotated[Optional[List[Literal['in', 'out', 'unknown']]], Field(description='Only these scope states (computed from the workspace scope).', max_length=3)]

Search = Annotated[Optional[str], Field(description='Case-insensitive text in the value or key.', max_length=MAX_SEARCH_CHARS)]


def criteria(
    types:        Optional[List[str]] = None,
    reviews:      Optional[List[str]] = None,
    scopes:       Optional[List[str]] = None,
    search:       Optional[str] = None,
    has_findings: Optional[bool] = None,
) -> AssetFilter:
    """
    A list filter from tool arguments.
    """

    return AssetFilter(types=list(types or []), reviews=list(reviews or []), scopes=list(scopes or []), search=search or None, has_findings=has_findings)


def masked_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    An asset record with credentials masked in its texts.
    """

    record = dict(record)

    for name in ('value', 'key'):
        if isinstance(record.get(name), str):
            record[name] = redact_text(record[name])

    for name in ('attributes', 'custom_fields'):
        if record.get(name):
            record[name] = redact_data(record[name])

    if record.get('note'):
        record['note'] = redact_text(record['note'])

    for observation in record.get('observations') or []:
        observation['details'] = redact_data(observation.get('details') or {})

    for relation in record.get('relations') or []:
        relation['peer']['label'] = redact_text(relation['peer']['label'])
        relation['details'] = redact_data(relation.get('details') or {})

    return record


def asset_result(record: Dict[str, Any], disclosure: Disclosure) -> Dict[str, Any]:
    """
    An asset (summary or detail) for an agent, redacted by policy.
    """

    return {**(record if disclosure.reveal else masked_record(record)), **disclosure.marker}
