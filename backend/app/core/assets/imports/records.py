"""
Owned inventory from DNS zones, nmap results and GraphQL introspection
(`docs/guides/assets.md`, "Import").

- DNS: zone-file lines (`name [ttl] [class] type data`, `$ORIGIN`, `@`,
  comments after `;`). A and AAAA give the host and the address it
  `resolves_to`; CNAME, MX and NS give the host they name, linked the
  same way for CNAME. TXT keeps its text (SPF, verification tokens) as
  the name's `txt` field. Other record types are skipped.
- nmap: the XML output (`-oX`). Each host's addresses and names, with
  names linked to the address, and each open port as a service the
  address `serves`, with the product and version nmap saw. Documents
  that declare entities are refused.
- GraphQL: an introspection result (`{"data": {"__schema": ...}}` or
  the schema itself) with the endpoint URL given: a `graphql` API and
  its endpoint, with the query, mutation and subscription field names.

Each record is reported as one import row; nothing is sent anywhere.
"""

import json
import re

from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree

from app.core.assets.drafts import AssetDraft, Evidence
from app.core.assets.imports.inventory import ParsedImport
from app.core.assets.keys import api_draft, endpoint_draft, host_draft, service_draft
from app.core.assets.limits import MAX_IMPORT_ROWS
from app.core.assets.structure import with_parents
from app.core.assets.types import RelationKind
from app.core.assets.values import split_url


Item = Tuple[Optional[int], Evidence, Dict[str, str]]

DNS_TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT')

CLASSES = ('IN', 'CH', 'HS')

MAX_GRAPHQL_FIELDS = 500


def absolute(name: str, origin: str) -> str:
    """
    A zone name made absolute against `$ORIGIN`, without the final dot.
    """

    if name == '@':
        return origin

    if name.endswith('.'):
        return name[:-1]

    return f'{name}.{origin}' if origin else name


def host(name: str) -> Optional[AssetDraft]:
    return host_draft(name.strip().rstrip('.'))


def parse_dns(content: str) -> Tuple[List[Item], ParsedImport]:
    """
    Hosts and addresses from zone-file records.

    Raises:
        ValueError: No usable record, or too many.
    """

    report = ParsedImport()
    items: List[Item] = []
    origin = ''
    previous = ''

    for number, raw in enumerate(content.splitlines(), start=1):
        line = raw.split(';', 1)[0].rstrip()

        if not line.strip():
            continue

        if line.startswith('$ORIGIN'):
            origin = line.split()[1].rstrip('.') if len(line.split()) > 1 else origin
            continue

        if line.startswith('$'):
            continue

        tokens = line.split()
        name = previous if raw[:1].isspace() else absolute(tokens.pop(0), origin)
        previous = name

        while tokens and (tokens[0].isdigit() or tokens[0].upper() in CLASSES):
            tokens.pop(0)

        if len(tokens) < 2:
            report.total += 1
            report.fail(number, 'Expected a record type and its data')
            continue

        kind, data = tokens[0].upper(), tokens[-1]

        if kind not in DNS_TYPES:
            continue

        report.total += 1

        if report.total > MAX_IMPORT_ROWS:
            raise ValueError(f'At most {MAX_IMPORT_ROWS} records per import')

        if kind == 'TXT':
            source = host(name)
            text = ' '.join(tokens[1:]).replace('" "', '').strip('"')

            if source is None:
                report.fail(number, f'Not a host: {name}')
                continue

            evidence = with_parents(source)
            evidence.add(source)
            items.append((number, evidence, {'txt': text[:200]}))
            continue

        source = host(name)
        target = host(data if kind in ('A', 'AAAA') else absolute(data, origin))

        if source is None or target is None:
            report.fail(number, f'Not a host: {name if source is None else data}')
            continue

        evidence = with_parents(source)
        evidence.merge(with_parents(target))

        if kind in ('A', 'AAAA', 'CNAME'):
            evidence.link(evidence.add(source), RelationKind.RESOLVES_TO, evidence.add(target), record=kind)

        items.append((number, evidence, {'dns': f'{kind} {data}'[:200]}))

    if not report.total:
        raise ValueError('No A, AAAA, CNAME, MX, NS or TXT record found')

    return items, report


def parse_nmap(content: str) -> Tuple[List[Item], ParsedImport]:
    """
    Addresses, names and open services from nmap XML.

    Raises:
        ValueError: Not nmap XML, entities declared, or too many hosts.
    """

    if re.search(r'<!ENTITY', content, re.IGNORECASE):
        raise ValueError('XML entities are not accepted')

    try:
        root = ElementTree.fromstring(content)
    except ElementTree.ParseError as error:
        raise ValueError(f'Not valid XML: {error}') from error

    if root.tag != 'nmaprun':
        raise ValueError('Not nmap XML output (expected <nmaprun>)')

    report = ParsedImport()
    items: List[Item] = []

    for number, node in enumerate(root.findall('host'), start=1):
        report.total += 1

        if report.total > MAX_IMPORT_ROWS:
            raise ValueError(f'At most {MAX_IMPORT_ROWS} hosts per import')

        state = node.find('status')

        if state is not None and state.get('state') not in (None, 'up'):
            continue

        address = next((item.get('addr') for item in node.findall('address') if item.get('addrtype') in ('ipv4', 'ipv6')), None)
        ip = host(address) if address else None

        if ip is None:
            report.fail(number, 'No IPv4 or IPv6 address')
            continue

        evidence = with_parents(ip)
        ip = evidence.add(ip)

        for name in node.findall('hostnames/hostname'):
            named = host(name.get('name') or '')

            if named is not None:
                evidence.merge(with_parents(named))
                evidence.link(evidence.add(named), RelationKind.RESOLVES_TO, ip, 0.9)

        for port in node.findall('ports/port'):
            if (port.find('state') is None) or port.find('state').get('state') != 'open':
                continue

            service = port.find('service')
            protocol = (service.get('name') if service is not None else None) or port.get('protocol') or 'tcp'
            draft = evidence.add(service_draft(address, int(port.get('portid') or 0), protocol))
            product = ' '.join(part for part in ((service.get('product') if service is not None else None), (service.get('version') if service is not None else None)) if part)

            if product:
                draft.attributes['product'] = product[:120]

            evidence.link(ip, RelationKind.SERVES, draft)

        items.append((number, evidence, {}))

    return items, report


def parse_graphql(content: str, base_url: Optional[str]) -> Tuple[Evidence, AssetDraft, Dict[str, List[str]]]:
    """
    A `graphql` API and its endpoint from an introspection result.

    Raises:
        ValueError: Not an introspection result, or no endpoint URL.
    """

    try:
        document = json.loads(content)
    except json.JSONDecodeError as error:
        raise ValueError(f'Not valid JSON: {error.msg}') from error

    schema = ((document.get('data') or {}).get('__schema') if isinstance(document, dict) else None) or (document.get('__schema') if isinstance(document, dict) else None)

    if not isinstance(schema, dict) or not isinstance(schema.get('types'), list):
        raise ValueError('Not a GraphQL introspection result (no "__schema" with "types")')

    if not base_url:
        raise ValueError('Give the GraphQL endpoint URL as base_url')

    scheme, name, port, path, _query = split_url(base_url)
    types = {item.get('name'): item for item in schema['types'] if isinstance(item, dict)}
    operations: Dict[str, List[str]] = {}

    for kind in ('queryType', 'mutationType', 'subscriptionType'):
        root = (schema.get(kind) or {}).get('name')
        fields = (types.get(root) or {}).get('fields') or []
        operations[kind.removesuffix('Type')] = [str(field.get('name'))[:128] for field in fields[:MAX_GRAPHQL_FIELDS] if isinstance(field, dict) and field.get('name')]

    api = api_draft('graphql', scheme, name, port, path or '/', None)
    endpoint = endpoint_draft('POST', scheme, name, port, path or '/')
    endpoint.attributes.update({key: value for key, value in operations.items() if value})
    api.attributes['types'] = len(types)

    evidence = with_parents(api)
    evidence.merge(with_parents(endpoint))
    evidence.link(evidence.add(api), RelationKind.DESCRIBES, evidence.add(endpoint))

    return evidence, api, operations
