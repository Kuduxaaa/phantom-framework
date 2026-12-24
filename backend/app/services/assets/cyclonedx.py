"""
The asset inventory as a CycloneDX 1.6 BOM (`docs/guides/assets.md`,
Export).

Asset management and compliance tools read CycloneDX, so an inventory
can move into them without a custom format:

- technologies become `framework` components, one per seen version;
- certificates become `cryptographic-asset` components;
- repositories become `application` components with a VCS reference;
- hosts (domains, subdomains, IPs), services, endpoints, APIs,
  WebSockets and cloud resources become `services`, with the value as
  an endpoint when it is a URL.

Parameters and email addresses have no CycloneDX counterpart and stay in
the JSON and CSV exports. Every entry keeps Phantom's view of it as
`phantom:*` properties (type, scope, review, ownership, first and last
seen) and a `bom-ref` of its asset id. The records are already masked
by the export redaction policy when it applies.
"""

import uuid

from datetime import datetime, timezone
from typing import Any, Dict, List


SPEC_VERSION = '1.6'

COMPONENT_TYPES = {'technology': 'framework', 'certificate': 'cryptographic-asset', 'repository': 'application'}
SERVICE_TYPES = frozenset({'domain', 'subdomain', 'ip', 'service', 'endpoint', 'api', 'websocket', 'cloud_resource'})


def properties(record: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    Phantom's fields of one asset as CycloneDX properties.
    """

    fields = (
        ('phantom:type', record.get('type')),
        ('phantom:scope', record.get('scope')),
        ('phantom:review', record.get('review')),
        ('phantom:ownership', record.get('ownership')),
        ('phantom:first_seen', record.get('first_seen_at')),
        ('phantom:last_seen', record.get('last_seen_at')),
        ('phantom:sources', ','.join(sorted(record.get('sources') or {}))),
    )

    return [{'name': name, 'value': str(value)} for name, value in fields if value not in (None, '')]


def components(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    The components of one technology, certificate or repository.
    """

    kind = record['type']
    base = {'type': COMPONENT_TYPES[kind], 'name': str(record['value'])[:256], 'properties': properties(record)}

    if kind == 'technology':
        versions = [str(item) for item in (record.get('attributes') or {}).get('versions') or []]

        if not versions:
            return [{**base, 'bom-ref': f'asset-{record["id"]}'}]

        return [{**base, 'bom-ref': f'asset-{record["id"]}-{index}', 'version': version} for index, version in enumerate(versions)]

    if kind == 'certificate':
        return [{**base, 'bom-ref': f'asset-{record["id"]}', 'cryptoProperties': {'assetType': 'certificate'}}]

    reference = [{'type': 'vcs', 'url': str(record['value'])}] if '://' in str(record['value']) else []

    return [{**base, 'bom-ref': f'asset-{record["id"]}', **({'externalReferences': reference} if reference else {})}]


def service(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    The service entry of one host, service, endpoint or API.
    """

    value = str(record['value'])
    entry: Dict[str, Any] = {'bom-ref': f'asset-{record["id"]}', 'name': value[:256], 'properties': properties(record)}

    if '://' in value:
        entry['endpoints'] = [value]

    return entry


def bom(records: List[Dict[str, Any]], redacted: bool, version: str) -> Dict[str, Any]:
    """
    The CycloneDX document of the selected assets.
    """

    built: List[Dict[str, Any]] = []
    services: List[Dict[str, Any]] = []

    for record in records:
        if record.get('type') in COMPONENT_TYPES:
            built += components(record)

        elif record.get('type') in SERVICE_TYPES:
            services.append(service(record))

    return {
        'bomFormat':    'CycloneDX',
        'specVersion':  SPEC_VERSION,
        'serialNumber': f'urn:uuid:{uuid.uuid4()}',
        'version':      1,
        'metadata': {
            'timestamp':  datetime.now(timezone.utc).isoformat(),
            'tools':      {'components': [{'type': 'application', 'name': 'Phantom', 'version': version}]},
            'properties': [{'name': 'phantom:redacted', 'value': 'true' if redacted else 'false'}],
        },
        'components': built,
        'services':   services,
    }
