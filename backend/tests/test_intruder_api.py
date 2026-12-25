"""
Intruder drafts over REST: create from a template or a flow in history,
validation, reconfiguring drafts only, template parsing, estimates with
payload collections, delete, and the user-only agent policy.
"""

from fastapi.testclient import TestClient

from app.models import FlowSource, ProxyFlow
from tests.intruder_support import API, attacks_url, create, template, values
from tests.payloads_support import append, create as create_collection


def seed_flow(client: TestClient, body: bytes = b'{"user": "bob", "n": 1}', truncated: bool = False) -> int:
    """
    Store a POST flow directly.
    """

    async def store() -> int:
        """
        Insert it.
        """

        async with client.app.state.container.session_factory() as session:
            flow = ProxyFlow(
                source            = FlowSource.PROXY,
                method            = 'POST',
                scheme            = 'https',
                host              = 'api.test',
                port              = 8443,
                path              = '/v1/login',
                query             = 'next=/§home',
                http_version      = 'HTTP/2',
                request_headers   = [[':authority', 'api.test'], ['Content-Type', 'application/json'], ['Cookie', 'sid=s3cr3t']],
                request_body      = body,
                request_size      = len(body),
                request_truncated = truncated,
                in_scope          = True,
            )

            session.add(flow)
            await session.commit()

            return flow.id

    return client.portal.call(store)


def test_create_from_template_parses_positions_and_counts(client: TestClient, workspace: dict) -> None:
    """
    A template draft stores its positions (byte and character offsets),
    the default name, the actor and the exact total.
    """

    attack = create(
        client, None,
        scheme       = 'http', host = '127.0.0.1', port = 8080,
        template     = template('/é/§a§?x=§1§'),
        strategy     = 'cluster_bomb',
        payload_sets = [values('x', 'y', 'z'), values('1', '2', position='2')],
    )

    assert attack['status'] == 'draft' and attack['actor'] == 'user' and attack['name'] == 'GET 127.0.0.1/é/a'
    assert attack['total'] == 6 and attack['options']['concurrency'] == 4
    assert [(item['name'], item['base'], item['char_start'], item['start']) for item in attack['positions']] == [('1', 'a', 7, 8), ('2', '1', 11, 12)]
    assert attack['payload_sets'][0] == {'source': {'kind': 'list', 'values': ['x', 'y', 'z']}, 'processing': []}


def test_create_from_flow_escapes_and_auto_marks(client: TestClient, workspace: dict) -> None:
    """
    A flow becomes an HTTP/1.1 template with its endpoint; pseudo-headers
    are dropped, a literal § is escaped, auto-mark marks query, cookie and
    JSON values.
    """

    flow_id = seed_flow(client)
    plain = create(client, None, flow_id=flow_id)
    marked = create(client, None, flow_id=flow_id, auto_mark=True)

    assert (plain['scheme'], plain['host'], plain['port'], plain['source_flow_id']) == ('https', 'api.test', 8443, flow_id)
    assert plain['template'].startswith('POST /v1/login?next=/\\§home HTTP/1.1\r\nContent-Type: application/json\r\nCookie: sid=s3cr3t')
    assert plain['positions'] == [] and plain['name'] == 'POST api.test/v1/login'
    assert [item['base'] for item in marked['positions']] == ['/§home', 's3cr3t', 'bob', '1']


def test_flow_bodies_that_cannot_be_templates_are_refused(client: TestClient, workspace: dict) -> None:
    """
    A binary or truncated request body cannot be a template; an unknown flow is not found.
    """

    binary = client.post(attacks_url(), json={'flow_id': seed_flow(client, b'\xff\xfe')})
    truncated = client.post(attacks_url(), json={'flow_id': seed_flow(client, truncated=True)})
    foreign = client.post(attacks_url(), json={'flow_id': 999_999})

    assert binary.status_code == 422 and 'not UTF-8' in binary.json()['error']['message']
    assert truncated.status_code == 422
    assert foreign.status_code == 404


def test_invalid_drafts_are_refused_with_the_field(client: TestClient, workspace: dict) -> None:
    """
    Missing endpoint fields, an unclosed marker, a set for an unknown
    position, an invalid regex and an unknown collection are refused.
    """

    base = {'scheme': 'http', 'host': '127.0.0.1', 'port': 80}

    missing = client.post(attacks_url(), json={'template': 'GET / HTTP/1.1\r\n\r\n'})
    unclosed = client.post(attacks_url(), json={**base, 'template': 'GET /§a HTTP/1.1\r\n\r\n'})
    unknown = client.post(attacks_url(), json={**base, 'template': template('/§a§'), 'payload_sets': [values('x', position='3')]})
    regex = client.post(attacks_url(), json={**base, 'template': template('/§a§'), 'matchers': [{'kind': 'text', 'mode': 'regex', 'value': '(x'}]})
    collection = client.post(attacks_url(), json={**base, 'template': template('/§a§'), 'payload_sets': [{'source': {'kind': 'collection', 'collection_id': 999}}]})
    rate = client.post(attacks_url(), json={**base, 'template': template('/§a§'), 'options': {'rate': 51}})

    assert missing.status_code == 422 and missing.json()['error']['details'] == {'missing': ['scheme', 'host', 'port']}
    assert unclosed.status_code == 422 and unclosed.json()['error']['details'] == {'field': 'template'}
    assert unknown.json()['error']['details'] == {'field': 'payload_sets[0].position'}
    assert regex.json()['error']['details'] == {'field': 'matchers[0].value'}
    assert collection.status_code == 404
    assert rate.status_code == 422


def test_only_drafts_are_reconfigured_but_any_attack_is_renamed(client: TestClient, workspace: dict) -> None:
    """
    PATCH changes a draft's configuration and recomputes positions and
    total; once started, only the name may change.
    """

    attack = create(client, None, scheme='http', host='127.0.0.1', port=9, template=template('/§a§'), payload_sets=[values('x')])
    url = f'{attacks_url()}/{attack["id"]}'

    changed = client.patch(url, json={'template': template('/§a§/§b§'), 'strategy': 'cluster_bomb', 'payload_sets': [values('1', '2')]}).json()

    assert len(changed['positions']) == 2 and changed['total'] == 4 and changed['strategy'] == 'cluster_bomb'

    client.post(f'{url}/start')

    renamed = client.patch(url, json={'name': 'Renamed'})
    refused = client.patch(url, json={'payload_sets': [values('z')]})

    assert renamed.status_code == 200 and renamed.json()['name'] == 'Renamed'
    assert refused.status_code == 409


def test_an_own_name_follows_the_request_and_a_given_one_stays(client: TestClient, workspace: dict) -> None:
    """
    A draft named after its request is renamed when the request changes;
    a name the user gave is kept.
    """

    attack = create(client, None, scheme='http', host='127.0.0.1', port=9, template=template('/§a§'), payload_sets=[values('x')])
    url = f'{attacks_url()}/{attack["id"]}'
    moved = client.patch(url, json={'host': 'localhost'}).json()

    assert '127.0.0.1' in attack['name'] and moved['name'] == attack['name'].replace('127.0.0.1', 'localhost')

    client.patch(url, json={'name': 'Mine'})

    assert client.patch(url, json={'host': '127.0.0.1'}).json()['name'] == 'Mine'


def test_positions_endpoint_parses_and_suggests(client: TestClient, workspace: dict) -> None:
    """
    Parsing returns positions, suggestions with their values, and the
    request marked with the suggestions.
    """

    response = client.post(f'{attacks_url()}/positions', json={'template': 'GET /a?id=§7§&q=x HTTP/1.1\r\n\r\n'})
    broken = client.post(f'{attacks_url()}/positions', json={'template': '§'})
    body = response.json()

    assert body['text'] == 'GET /a?id=7&q=x HTTP/1.1\r\n\r\n'
    assert [item['base'] for item in body['positions']] == ['7']
    assert [(item['kind'], item['key'], item['value']) for item in body['suggestions']] == [('query', 'id', '7'), ('query', 'q', 'x')]
    assert body['auto'] == 'GET /a?id=§7§&q=§x§ HTTP/1.1\r\n\r\n'
    assert broken.status_code == 422


def test_estimate_reads_workspace_and_global_collections(client: TestClient, workspace: dict) -> None:
    """
    Collection sets count the collection's items, of the workspace and of the
    global library, with their names.
    """

    local = create_collection(client, 'Local')
    shared = create_collection(client, 'Shared')
    append(client, local, ['a', 'b', 'c'])
    append(client, shared, ['1', '2'])

    attack = create(
        client, None, scheme='http', host='127.0.0.1', port=9, template=template('/§a§/§b§'), strategy='pitchfork',
        payload_sets = [
            {'position': '1', 'source': {'kind': 'collection', 'collection_id': local['id']}},
            {'position': '2', 'source': {'kind': 'collection', 'collection_id': shared['id']}},
        ],
    )

    estimate = client.post(f'{attacks_url()}/{attack["id"]}/estimate').json()

    assert estimate['total'] == 2 and estimate['can_start'] and estimate['quota'] == {'max_requests': 100000, 'max_rate': None, 'agent': False}
    assert [(item['key'], item['count'], item['collection_name']) for item in estimate['sets']] == [('1', 3, 'Local'), ('2', 2, 'Shared')]
    assert estimate['warnings'] == ['The sets differ in size; pitchfork stops after the shortest (2)']
    assert estimate['seconds'] == 0.2


def test_list_get_and_delete(client: TestClient, workspace: dict) -> None:
    """
    Attacks list newest first and filter by status; delete removes one.
    """

    first = create(client, None, scheme='http', host='127.0.0.1', port=9, template=template('/§a§'), payload_sets=[values('x')])
    second = create(client, None, scheme='http', host='127.0.0.1', port=9, template=template('/§b§'), payload_sets=[values('y')])

    listed = client.get(attacks_url()).json()
    drafts = client.get(attacks_url(), params={'status': 'running'}).json()

    assert [item['id'] for item in listed] == [second['id'], first['id']] and 'template' not in listed[0]
    assert drafts == []
    assert client.delete(f'{attacks_url()}/{first["id"]}').status_code == 204
    assert client.get(f'{attacks_url()}/{first["id"]}').status_code == 404


def test_agent_policy_is_user_only(client: TestClient) -> None:
    """
    The policy defaults to `allowed`; the user changes it; a request with
    MCP transport headers is refused.
    """

    assert client.get(f'{API}/settings/intruder').json() == {'agents': 'allowed'}

    changed = client.put(f'{API}/settings/intruder', json={'agents': 'preview'})
    tunnelled = client.put(f'{API}/settings/intruder', json={'agents': 'allowed'}, headers={'Mcp-Session-Id': 'x'})
    invalid = client.put(f'{API}/settings/intruder', json={'agents': 'everything'})

    assert changed.json() == {'agents': 'preview'}
    assert tunnelled.status_code == 403 and tunnelled.json()['error']['details'] == {'setting': 'intruder.agents'}
    assert invalid.status_code == 422
    assert client.get(f'{API}/settings/intruder').json() == {'agents': 'preview'}
