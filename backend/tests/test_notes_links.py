"""
Note reference tests: the `[[kind:id]]` syntax, resolution without
copying data, objects that are gone, backlinks and the graph.
"""

from datetime import datetime, timezone
from typing import Tuple

from fastapi.testclient import TestClient

from app.core.notes import LinkKind, distinct_links, find_links
from app.models import ResearchAsset, Scan, ScanType
from tests.annotations_support import finding, seed_flows, target
from tests.notes_support import create, notes_url, patch, read


def seed_scan_and_asset(client: TestClient, target_id: int) -> Tuple[int, int]:
    """
    Store a scan and an asset of a target, as the runner would.
    """

    async def insert() -> Tuple[int, int]:
        """
        Insert both rows.
        """

        async with client.app.state.container.session_factory() as session:
            scan = Scan(target_id=target_id, scan_type=ScanType.DNS_RESOLUTION)
            now = datetime.now(timezone.utc)
            asset = ResearchAsset(
                asset_type    = 'subdomain',
                key           = 'api.a.test',
                value         = 'api.a.test',
                host          = 'api.a.test',
                first_seen_at = now,
                last_seen_at  = now,
                origin        = 'manual',
                sources       = {},
                attributes    = {},
                custom_fields = {},
            )

            session.add_all([scan, asset])
            await session.commit()

            return scan.id, asset.id

    return client.portal.call(insert)


def test_syntax_parses_aliases_and_skips_code() -> None:
    """
    References carry an optional alias; repeats collapse; fenced and
    inline code and unknown kinds are text.
    """

    body = (
        'See [[finding:3]] and [[flow:812|the login replay]] then [[finding:3]].\n'
        '`[[target:1]]` is code, so is\n```\n[[scan:2]]\n```\n'
        '[[evidence:4]] [[flow:x]] [[note:7|]]\n'
    )

    matches = find_links(body)

    assert [(match.kind.value, match.object_id, match.alias) for match in matches] == [
        ('finding', 3, None), ('flow', 812, 'the login replay'), ('finding', 3, None),
    ]
    assert distinct_links(body) == [(LinkKind.FINDING, 3), (LinkKind.FLOW, 812)]
    assert distinct_links('~~~md\n[[note:1]]\n~~~\n[[note:2]]') == [(LinkKind.NOTE, 2)]


def test_references_resolve_to_current_labels(client: TestClient, workspace: dict) -> None:
    """
    Every kind resolves to the object's current label in first-mention
    order; global payload collections count; nothing is copied, so a
    rename shows at the next read.
    """

    flow_id = seed_flows(client, [{'method': 'POST', 'host': 'a.test', 'path': '/login', 'query': 'token=abc'}])[0]
    owner = target(client, '127.0.0.1')
    issue = finding(client, owner['id'], 'SQL injection')
    scan_id, asset_id = seed_scan_and_asset(client, owner['id'])
    library = client.post('/api/v1/payloads/collections', json={'name': 'SQLi basics'}).json()
    other = create(client, title='Recon')

    body = (
        f'[[flow:{flow_id}]] [[target:{owner["id"]}]] [[finding:{issue["id"]}|the SQLi]] [[scan:{scan_id}]] '
        f'[[asset:{asset_id}]] [[note:{other["id"]}]] [[payloads:{library["id"]}]] [[attack:77]] [[repeater:66]]'
    )

    note = create(client, title='Map', body=body)
    labels = {link['kind']: (link['label'], link['exists']) for link in note['links']}

    assert [link['kind'] for link in note['links']] == ['flow', 'target', 'finding', 'scan', 'asset', 'note', 'payloads', 'attack', 'repeater']
    assert labels['flow'] == ('POST a.test/login', True) and 'abc' not in str(note['links'])
    assert labels['target'] == ('127.0.0.1', True) and labels['finding'] == ('SQL injection', True)
    assert labels['scan'] == ('dns_resolution scan of 127.0.0.1', True) and labels['asset'] == ('api.a.test', True)
    assert labels['note'] == ('Recon', True) and labels['payloads'] == ('SQLi basics', True)
    assert labels['attack'] == ('attack 77', False) and labels['repeater'] == ('repeater 66', False)
    assert note['links'][2]['alias'] == 'the SQLi' and note['link_count'] == 9

    patch(client, other['id'], title='Recon v2')

    assert {link['label'] for link in read(client, note['id'])['links']} >= {'Recon v2'}


def test_deleted_objects_read_as_missing_without_breaking_the_note(client: TestClient, workspace: dict) -> None:
    """
    Deleting a flow, a finding, a target or a referenced note leaves the
    note as written; its references read `exists: false`, with the alias
    when one was written, and backlinks still find the note.
    """

    flow_id = seed_flows(client, [{}])[0]
    owner = target(client, '127.0.0.1')
    issue = finding(client, owner['id'])
    cited = create(client, title='Cited')
    body = f'[[flow:{flow_id}]] [[finding:{issue["id"]}|XSS on search]] [[target:{owner["id"]}]] [[note:{cited["id"]}]]'
    note = create(client, title='Evidence', body=body)

    client.delete(f'/api/v1/flows/{flow_id}')
    client.delete(f'/api/v1/targets/{owner["id"]}')
    client.delete(f'{notes_url()}/{cited["id"]}')

    fetched = read(client, note['id'])
    backlinks = client.get(f'{notes_url()}/backlinks', params={'kind': 'finding', 'id': issue['id']}).json()

    assert fetched['body'] == body and [link['exists'] for link in fetched['links']] == [False, False, False, False]
    assert [link['label'] for link in fetched['links']] == [f'flow {flow_id}', 'XSS on search', f'target {owner["id"]}', f'note {cited["id"]}']
    assert backlinks['object']['exists'] is False and [item['id'] for item in backlinks['notes']] == [note['id']]


def test_backlinks_of_objects_and_notes(client: TestClient, workspace: dict) -> None:
    """
    An object's backlinks list every referencing note, newest change
    first; a note's read lists the notes that reference it; removing the
    reference removes the backlink.
    """

    owner = target(client, '127.0.0.1')
    hub = create(client, title='Hub')
    first = create(client, title='First', body=f'[[target:{owner["id"]}]] [[note:{hub["id"]}]]')
    second = create(client, title='Second', body=f'about [[target:{owner["id"]}|the app]]')

    found = client.get(f'{notes_url()}/backlinks', params={'kind': 'target', 'id': owner['id']}).json()

    assert found['object'] == {'kind': 'target', 'id': owner['id'], 'label': '127.0.0.1', 'exists': True, 'alias': None}
    assert [item['title'] for item in found['notes']] == ['Second', 'First']
    assert [ref['title'] for ref in read(client, hub['id'])['backlinks']] == ['First']

    patch(client, first['id'], body='nothing here')

    assert read(client, hub['id'])['backlinks'] == []
    assert client.get(f'{notes_url()}/backlinks', params={'kind': 'target', 'id': owner['id']}).json()['notes'][0]['id'] == second['id']
    assert client.get(f'{notes_url()}/backlinks', params={'kind': 'evidence', 'id': 1}).status_code == 422


def test_graph_has_every_note_and_each_reference(client: TestClient, workspace: dict) -> None:
    """
    The graph holds every active note, each referenced object (missing
    ones flagged) and one edge per reference.
    """

    owner = target(client, '127.0.0.1')
    lonely = create(client, title='Lonely')
    note = create(client, title='Linked', body=f'[[target:{owner["id"]}]] [[flow:999]] [[note:{lonely["id"]}]]')
    archived = create(client, title='Archived', body='[[flow:1000]]')

    client.post(f'{notes_url()}/{archived["id"]}/archive')

    graph = client.get(f'{notes_url()}/graph').json()
    nodes = {node['key']: node for node in graph['nodes']}
    everything = client.get(f'{notes_url()}/graph', params={'archived': True}).json()

    assert set(nodes) == {f'note:{lonely["id"]}', f'note:{note["id"]}', f'target:{owner["id"]}', 'flow:999'}
    assert nodes['flow:999']['exists'] is False and nodes[f'target:{owner["id"]}']['label'] == '127.0.0.1'
    assert len(graph['edges']) == 3 and {edge['source'] for edge in graph['edges']} == {f'note:{note["id"]}'}
    assert graph['truncated'] is False and len(everything['edges']) == 4
