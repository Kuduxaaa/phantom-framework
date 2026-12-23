"""
A scan that matches one weakness in one place through several signatures
records a single finding, not a cluster: the second report of the same
CWE at the same URL and parameter is skipped.
"""

from fastapi.testclient import TestClient

from app.services.finding_service import FindingService
from tests.annotations_support import target, vault_url


def record(client: TestClient, vault_id: int, target_id: int, signature_id: int, title: str, cwe: str, url: str, severity: str = 'high', evidence=None):
    async def go():
        async with client.app.state.container.session_factory() as session:
            service = FindingService(session, client.app.state.container.bus)

            return await service.record_from_engine(
                vault_id     = vault_id,
                target_id    = target_id,
                scan_id      = None,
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


def test_one_weakness_in_one_place_is_one_finding(client: TestClient, vault: dict) -> None:
    host = target(client, vault['id'], '127.0.0.1')
    url = 'http://127.0.0.1:8097/search'

    first = record(client, vault['id'], host['id'], 10, 'XSS Polyglot Payload Detection', 'CWE-79', url)
    second = record(client, vault['id'], host['id'], 11, 'Reflected XSS - Tag Injection', 'CWE-79', url)

    assert first is not None
    assert second is None

    listed = client.get(f'{vault_url(vault["id"])}/findings').json()
    xss = [row for row in listed if row.get('cwe_id') == 'CWE-79' and row.get('affected_url') == url]

    assert len(xss) == 1


def test_a_different_place_or_weakness_is_its_own_finding(client: TestClient, vault: dict) -> None:
    host = target(client, vault['id'], '127.0.0.1')

    xss_search = record(client, vault['id'], host['id'], 10, 'XSS', 'CWE-79', 'http://127.0.0.1:8097/search')
    xss_page = record(client, vault['id'], host['id'], 10, 'XSS', 'CWE-79', 'http://127.0.0.1:8097/page')
    sqli_search = record(client, vault['id'], host['id'], 12, 'SQLi', 'CWE-89', 'http://127.0.0.1:8097/search')

    assert xss_search is not None
    assert xss_page is not None
    assert sqli_search is not None


def test_the_surviving_finding_keeps_the_highest_severity(client: TestClient, vault: dict) -> None:
    host = target(client, vault['id'], '127.0.0.1')
    url = 'http://127.0.0.1:8097/search'

    record(client, vault['id'], host['id'], 10, 'XSS - Parameter Fuzzing', 'CWE-79', url, severity='medium')
    record(client, vault['id'], host['id'], 11, 'XSS Polyglot', 'CWE-79', url, severity='high')

    listed = client.get(f'{vault_url(vault["id"])}/findings').json()
    xss = [row for row in listed if row.get('cwe_id') == 'CWE-79' and row.get('affected_url') == url]

    assert len(xss) == 1
    assert xss[0]['severity'] == 'high'


def test_the_surviving_finding_keeps_the_proof_bytes(client: TestClient, vault: dict) -> None:
    host = target(client, vault['id'], '127.0.0.1')
    url = 'http://127.0.0.1:8097/search'

    reflected = {'matches': [{'url': url, 'reflection': '…Results for <svg/onload=alert(1)>…'}]}

    record(client, vault['id'], host['id'], 10, 'XSS - Parameter Fuzzing', 'CWE-79', url)
    record(client, vault['id'], host['id'], 11, 'Reflected XSS - Tag Injection', 'CWE-79', url, evidence=reflected)

    listed = client.get(f'{vault_url(vault["id"])}/findings').json()
    xss = [row for row in listed if row.get('cwe_id') == 'CWE-79' and row.get('affected_url') == url]

    assert len(xss) == 1
    assert xss[0]['title'] == 'Reflected XSS - Tag Injection'
    assert any(match.get('reflection') for match in (xss[0].get('evidence') or {}).get('matches') or [])
