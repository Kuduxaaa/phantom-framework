"""
Intruder workspace isolation: attacks of one workspace are not reachable from
another, payload collections follow the payload reachability rules, and
deleting a workspace stops and removes its running attacks.
"""


from fastapi.testclient import TestClient

from tests.intruder_support import action, create, results, target_server, template, wait_for
from tests.payloads_support import append, create as create_collection
from tests.test_intruder_api import seed_flow


def test_payloads_lifted_from_traffic_are_flagged_captured(client: TestClient, workspace: dict) -> None:
    """
    Values of collection items that came from a flow carry `captured`, so
    agents and exports can mask them whole.
    """

    flow_id = seed_flow(client)
    collection = create_collection(client, 'Lifted')
    append(client, collection, ['typed'])
    append(client, collection, ['sid=s3cr3t'], source={'kind': 'flow', 'id': flow_id, 'part': 'request'})

    with target_server() as target:
        attack = create(client, target, template=template('/§x§'), payload_sets=[{'source': {'kind': 'collection', 'collection_id': collection['id']}}])
        action(client, attack['id'], 'start')
        wait_for(client, attack['id'], lambda item: item['status'] == 'completed' and not item['active'])

    found = [row['payloads'][0] for row in results(client, attack['id'])]

    assert found == [{'position': '1', 'value': 'typed', 'captured': False}, {'position': '1', 'value': 'sid=s3cr3t', 'captured': True}]
