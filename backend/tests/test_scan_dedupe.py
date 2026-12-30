"""
A scan that matches one weakness in one place through several signatures
records a single finding, not a cluster: the second report of the same
CWE at the same URL and parameter is skipped.
"""

from fastapi.testclient import TestClient

from app.models import Scan, ScanStatus, ScanType
from app.services.finding_service import FindingService
from tests.annotations_support import target, workspace_url


def make_scan(client: TestClient, target_id: int) -> int:
    async def go():
        async with client.app.state.container.session_factory() as session:
            scan = Scan(target_id=target_id, scan_type=ScanType.VULNERABILITY_SCAN, status=ScanStatus.COMPLETED, findings_count=0)
            session.add(scan)
            await session.commit()

            return scan.id

    return client.portal.call(go)


def scan_count(client: TestClient, scan_id: int) -> int:
    async def go():
        async with client.app.state.container.session_factory() as session:
            return (await session.get(Scan, scan_id)).findings_count

    return client.portal.call(go)


def record(client: TestClient, target_id: int, signature_id: int, title: str, cwe: str, url: str, severity: str = 'high', evidence=None, scan_id=None):
    async def go():
        async with client.app.state.container.session_factory() as session:
            service = FindingService(session, client.app.state.container.bus)

            return await service.record_from_engine(
                target_id    = target_id,
                scan_id      = scan_id,
                signature_id = signature_id,
                values       = {
                    'title':              title,
                    'severity':           severity,
                    'affected_url':       url,
                    'affected_parameter': 'q',
                    'cwe_id':             cwe,
                    'evidence':           evidence if evidence is not None else {},
                    'confidence':         'firm',
                },
            )

    return client.portal.call(go)


def test_one_weakness_in_one_place_is_one_finding(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    url = 'http://127.0.0.1:8097/search'

    first = record(client, host['id'], 10, 'XSS Polyglot Payload Detection', 'CWE-79', url)
    second = record(client, host['id'], 11, 'Reflected XSS - Tag Injection', 'CWE-79', url)

    assert first.created and first.confirmed
    assert not second.created and second.confirmed

    listed = client.get(f'{workspace_url()}/findings').json()
    xss = [row for row in listed if row.get('cwe_id') == 'CWE-79' and row.get('affected_url') == url]

    assert len(xss) == 1


def test_a_re_scan_reports_the_same_weakness_again(client: TestClient, workspace: dict) -> None:
    """
    Running the same scan a second time must not look like it found nothing:
    the already-tracked weakness is re-confirmed and counts again, even
    though no new finding is created.
    """

    host = target(client, '127.0.0.1')
    url = 'http://127.0.0.1:8097/search'

    confirmed = [record(client, host['id'], 11, 'Reflected XSS - Tag Injection', 'CWE-79', url).confirmed for _ in range(5)]

    assert confirmed == [True, True, True, True, True]
    assert [r for r in confirmed].count(True) == 5

    listed = client.get(f'{workspace_url()}/findings').json()
    xss = [row for row in listed if row.get('cwe_id') == 'CWE-79' and row.get('affected_url') == url]

    assert len(xss) == 1


def test_a_re_scan_does_not_rewrite_what_the_old_scan_found(client: TestClient, workspace: dict) -> None:
    """
    When a re-scan re-confirms a weakness, the finding moves to the new
    scan. The old scan found it all the same (it keeps the finding among
    what it observed), so its count must stay as it was.
    """

    host = target(client, '127.0.0.1')
    url = 'http://127.0.0.1:8097/search'

    first_scan = make_scan(client, host['id'])
    second_scan = make_scan(client, host['id'])

    created = record(client, host['id'], 11, 'Reflected XSS - Tag Injection', 'CWE-79', url, scan_id=first_scan)

    assert created.created
    assert scan_count(client, first_scan) == 0  # the runner sets this at completion; recording does not

    # Simulate the first scan having recorded its one finding.
    async def seed():
        async with client.app.state.container.session_factory() as session:
            scan = await session.get(Scan, first_scan)
            scan.findings_count = 1
            await session.commit()

    client.portal.call(seed)

    reconfirm = record(client, host['id'], 11, 'Reflected XSS - Tag Injection', 'CWE-79', url, scan_id=second_scan)

    assert reconfirm.confirmed and not reconfirm.created
    assert scan_count(client, first_scan) == 1


def test_a_different_place_or_weakness_is_its_own_finding(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')

    xss_search = record(client, host['id'], 10, 'XSS', 'CWE-79', 'http://127.0.0.1:8097/search')
    xss_page = record(client, host['id'], 10, 'XSS', 'CWE-79', 'http://127.0.0.1:8097/page')
    sqli_search = record(client, host['id'], 12, 'SQLi', 'CWE-89', 'http://127.0.0.1:8097/search')

    assert xss_search.created
    assert xss_page.created
    assert sqli_search.created


def test_the_surviving_finding_keeps_the_highest_severity(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    url = 'http://127.0.0.1:8097/search'

    record(client, host['id'], 10, 'XSS - Parameter Fuzzing', 'CWE-79', url, severity='medium')
    record(client, host['id'], 11, 'XSS Polyglot', 'CWE-79', url, severity='high')

    listed = client.get(f'{workspace_url()}/findings').json()
    xss = [row for row in listed if row.get('cwe_id') == 'CWE-79' and row.get('affected_url') == url]

    assert len(xss) == 1
    assert xss[0]['severity'] == 'high'


def test_the_surviving_finding_keeps_the_proof_bytes(client: TestClient, workspace: dict) -> None:
    host = target(client, '127.0.0.1')
    url = 'http://127.0.0.1:8097/search'

    reflected = {'matches': [{'url': url, 'reflection': '…Results for <svg/onload=alert(1)>…'}]}

    record(client, host['id'], 10, 'XSS - Parameter Fuzzing', 'CWE-79', url)
    record(client, host['id'], 11, 'Reflected XSS - Tag Injection', 'CWE-79', url, evidence=reflected)

    listed = client.get(f'{workspace_url()}/findings').json()
    xss = [row for row in listed if row.get('cwe_id') == 'CWE-79' and row.get('affected_url') == url]

    assert len(xss) == 1
    assert xss[0]['title'] == 'Reflected XSS - Tag Injection'
    assert any(match.get('reflection') for match in (xss[0].get('evidence') or {}).get('matches') or [])


def test_a_scan_confirms_what_an_agent_recorded_with_a_value_in_the_url(client: TestClient, workspace: dict) -> None:
    """
    An agent records `/search?q=1`, a scan `/search`: one bug, one finding,
    in the words and with the severity it was written with.
    """

    host = target(client, '127.0.0.1')
    base = f'{workspace_url()}/findings'
    url = 'http://127.0.0.1:8097/search'
    fields = {'target_id': host['id'], 'title': 'XSS in search', 'severity': 'medium', 'cwe_id': 'CWE-79', 'affected_parameter': 'q'}

    written = client.post(base, json={**fields, 'affected_url': f'{url}?q=1'}).json()
    scan_id = make_scan(client, host['id'])
    seen = record(client, host['id'], 10, 'XSS: GET /search', 'CWE-79', url, evidence={'matches': [{'reflection': '<b>'}]}, scan_id=scan_id)

    assert not seen.created and seen.confirmed and seen.finding.id == written['id']

    kept = client.get(f'{base}/{written["id"]}').json()

    assert (kept['title'], kept['severity'].lower()) == ('XSS in search', 'medium')
    assert kept['evidence']['matches']

    other = record(client, host['id'], 10, 'XSS: GET /other', 'CWE-79', 'http://127.0.0.1:8097/other', scan_id=scan_id)

    assert other.created


def test_a_repeat_adds_the_proof_and_keeps_what_the_user_wrote(client: TestClient, workspace: dict) -> None:
    """
    A finding recorded without proof takes it from the next scan; the
    user's title and severity stay, and later proof does not replace it.
    """

    host = target(client, '127.0.0.1')
    url = 'http://127.0.0.1:8097/api/user'
    proof = lambda text: {'matches': [{'url': url, 'reflection': text}], 'total_matches': 1}

    first = record(client, host['id'], 10, 'Open policy', 'CWE-942', url, evidence={'matches': [{'url': url, 'reflection': None}]})
    path = f'{workspace_url()}/findings/{first.finding.id}'
    client.patch(path, json={'severity': 'low'})

    record(client, host['id'], 10, 'Open policy', 'CWE-942', url, evidence=proof('x-policy: open'))
    record(client, host['id'], 10, 'Open policy', 'CWE-942', url, evidence=proof('x-policy: later'))

    kept = client.get(path).json()

    assert kept['evidence']['matches'][0]['reflection'] == 'x-policy: open'
    assert kept['severity'] == 'low'


def test_spacing_in_a_title_does_not_make_a_new_finding(client: TestClient, workspace: dict) -> None:
    """
    Without a CWE the title decides, as it is stored.
    """

    host = target(client, '127.0.0.1')
    outcomes = [record(client, host['id'], 12, 'Exposed  panel ', None, 'http://127.0.0.1:8097/panel') for _ in range(2)]

    assert [outcome.created for outcome in outcomes] == [True, False]
