"""
The validation report counts matchers wherever they sit: a Nuclei-style
signature keeps its matchers inside each request, so the count has to look
there, not only at the top level, or a real signature reads as "0 matchers".
"""

from fastapi.testclient import TestClient


BASE = '/api/v1/signatures'

PER_REQUEST = """
id: count-probe
name: Count probe
version: '1.0'
author: Lab
severity: low
tags: [lab]
requests:
  - method: GET
    path: ["{{BaseURL}}/a"]
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["secret"]
"""


def test_validation_counts_matchers_inside_requests(client: TestClient) -> None:
    report = client.post(f'{BASE}/validate', json={'template': PER_REQUEST}).json()

    assert report['valid'] is True
    assert report['metadata']['requests'] == 1
    assert report['metadata']['matchers'] == 2
