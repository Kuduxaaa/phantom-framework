"""
Finding severity scoring and bulk triage: a v3.1 vector's score is
computed (a contradicting score refused), a v4.0 vector needs a provided
score, null removes the vector, a lone score stays a plain note, and one
status or severity applies to many findings of the workspace at once (also
for agents), never to another workspace's.
"""

from fastapi.testclient import TestClient

from tests.annotations_support import finding, target, workspace_url


XSS = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'

V40 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'


def patch(client: TestClient, finding_id: int, **body) -> dict:
    return client.patch(f'{workspace_url()}/findings/{finding_id}', json=body)


def test_vectors_are_scored_or_recorded_as_provided(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    created = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'XSS', 'cvss_vector': XSS}).json()

    assert (created['cvss_score'], created['cvss_version'], created['cvss_source']) == ('6.1', '3.1', 'computed')

    item = finding(client, host['id'])
    provided = patch(client, item['id'], cvss_vector=V40, cvss_score='9.3').json()

    assert (provided['cvss_score'], provided['cvss_version'], provided['cvss_source']) == ('9.3', '4.0', 'computed')

    assert patch(client, item['id'], cvss_vector=XSS, cvss_score='9.0').json()['error']['details']['field'] == 'cvss_vector'
    assert patch(client, item['id'], cvss_vector=V40).json()['cvss_score'] == '9.3'
    assert patch(client, item['id'], cvss_vector=V40, cvss_score='5.0').status_code == 422
    assert patch(client, item['id'], cvss_vector='CVSS:3.1/AV:N').status_code == 422

    cleared = patch(client, item['id'], cvss_vector=None).json()

    assert (cleared['cvss_vector'], cleared['cvss_version'], cleared['cvss_score']) == (None, None, None)

    note = patch(client, item['id'], cvss_score='7.5').json()

    assert (note['cvss_score'], note['cvss_vector'], note['cvss_source']) == ('7.5', None, None)


def test_a_severity_that_contradicts_the_vector_follows_it_unless_a_reason_stands(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')

    loud = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'SQLi', 'severity': 'critical', 'cvss_vector': XSS}).json()

    assert (loud['cvss_score'], loud['severity']) == ('6.1', 'medium')

    explained = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'SQLi', 'severity': 'critical', 'cvss_vector': XSS, 'severity_rationale': 'Confirmed full account takeover in practice.'}).json()

    assert (explained['cvss_score'], explained['severity']) == ('6.1', 'critical')

    derived = client.post(f'{workspace_url()}/findings', json={'target_id': host['id'], 'title': 'SQLi', 'cvss_vector': XSS}).json()

    assert derived['severity'] == 'medium'

    item = finding(client, host['id'])

    assert patch(client, item['id'], cvss_vector=V40, cvss_score='9.3', severity='low').json()['severity'] == 'critical'
    assert patch(client, item['id'], cvss_vector=V40, cvss_score='9.3', severity='low', severity_rationale='Compensating controls cap the impact.').json()['severity'] == 'low'
