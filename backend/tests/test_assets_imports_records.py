"""
Inventory from DNS zones, nmap XML and GraphQL introspection: hosts,
addresses, services and APIs with the relations between them; entities
in XML are refused; nothing is sent anywhere.
"""

import json

from fastapi.testclient import TestClient

from tests.annotations_support import workspace_url


ZONE = """$ORIGIN acme.test.
$TTL 3600
@        IN  NS    ns1.acme.test.
api      300 IN  A     10.0.0.5
         IN  AAAA  2001:db8::5
www      IN  CNAME api
mail     IN  MX    10 mx.acme.test.
old      IN  TXT   "v=spf1 -all"
"""

NMAP = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap">
  <host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="api.acme.test" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25"/></port>
      <port protocol="tcp" portid="22"><state state="filtered"/><service name="ssh"/></port>
    </ports>
  </host>
</nmaprun>"""

GRAPHQL = json.dumps({'data': {'__schema': {
    'queryType': {'name': 'Query'}, 'mutationType': {'name': 'Mutation'}, 'subscriptionType': None,
    'types': [
        {'name': 'Query', 'fields': [{'name': 'me'}, {'name': 'orders'}]},
        {'name': 'Mutation', 'fields': [{'name': 'placeOrder'}]},
        {'name': 'Order', 'fields': [{'name': 'id'}]},
    ],
}}})


def values(client: TestClient, kind: str) -> set:
    rows = client.get(f'{workspace_url()}/assets', params={'type': kind, 'review': ['discovered', 'accepted', 'ignored']}).json()['items']

    return {row['value'] for row in rows}


def test_dns_zone_records(client: TestClient, workspace: dict) -> None:
    result = client.post(f'{workspace_url()}/assets/import', json={'format': 'dns', 'content': ZONE, 'dry_run': False})

    assert result.status_code == 200, result.text
    assert (result.json()['rows'], result.json()['valid']) == (6, 6)

    assert {'api.acme.test', 'www.acme.test', 'mx.acme.test', 'ns1.acme.test'} <= values(client, 'subdomain')
    assert {'10.0.0.5', '2001:db8::5'} <= values(client, 'ip')


def test_nmap_xml_services(client: TestClient, workspace: dict) -> None:
    client.post(f'{workspace_url()}/assets/import', json={'format': 'nmap', 'content': NMAP, 'dry_run': False})

    services = values(client, 'service')

    assert any(value.startswith('10.0.0.5:443') for value in services)
    assert not any(':22' in value for value in services)

    hostile = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><nmaprun>&a;</nmaprun>'

    assert client.post(f'{workspace_url()}/assets/import', json={'format': 'nmap', 'content': hostile}).status_code == 422


def test_graphql_introspection(client: TestClient, workspace: dict) -> None:
    preview = client.post(f'{workspace_url()}/assets/import', json={'format': 'graphql', 'content': GRAPHQL, 'base_url': 'https://api.acme.test/graphql'}).json()

    assert preview['api']['operations'] == 3
    assert client.post(f'{workspace_url()}/assets/import', json={'format': 'graphql', 'content': GRAPHQL}).status_code == 422
