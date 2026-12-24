"""
Deleting the newest finding does not give its id to the next one, so a
report section can never silently show another finding.
"""

from fastapi.testclient import TestClient

from app.models import ProxyFlow, Scan, Target
from app.models.finding import Finding
from app.models.notes import Note
from tests.annotations_support import target


API = '/api/v1'


def test_a_deleted_finding_keeps_its_id(client: TestClient, workspace: dict) -> None:
    """
    The next finding gets a new id.
    """

    findings = f'{API}/findings'
    target_id = target(client, '127.0.0.1')['id']

    def create() -> int:
        response = client.post(findings, json={'title': 'IDOR', 'severity': 'high', 'target_id': target_id})

        assert response.status_code == 201, response.text

        return response.json()['id']

    first = create()

    assert client.delete(f'{findings}/{first}').status_code == 204
    assert create() > first


def test_everything_a_report_cites_counts_its_ids() -> None:
    """
    Findings, notes and history requests, and the targets and scans they
    came from.
    """

    for model in (Finding, Note, ProxyFlow, Target, Scan):
        assert model.__table__.dialect_options['sqlite']['autoincrement'] is True
