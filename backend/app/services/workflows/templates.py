"""
Ready-made workflows (`docs/guides/workflows.md`, "Templates").

Each template states what it does, the capabilities it uses (its node
kinds, derived from the steps so they cannot drift), where it comes from
and what it needs in the workspace. A template is copied into a workspace as an
ordinary workflow the user can change; it grants nothing by itself.
"""

from typing import Any, Dict, List

from app.schemas.workflow import TemplateRead


PROVENANCE = 'Built into Phantom; reviewed with each release'

TEMPLATES: List[Dict[str, Any]] = [
    {
        'key': 'triage-digest',
        'name': 'Daily triage digest',
        'description': 'Every day, count the findings still new or in triage and notify you with the breakdown.',
        'requires': ['Some findings'],
        'triggers': [{'kind': 'schedule', 'every_minutes': 1440}],
        'steps': [
            {'id': 'open', 'kind': 'findings.select', 'params': {'statuses': ['new', 'triaging']}},
            {'id': 'count', 'kind': 'findings.summarize', 'inputs': {'findings': 'open.findings'}},
            {'id': 'tell', 'kind': 'notify', 'params': {'title': 'Findings waiting for triage'}, 'inputs': {'text': 'count.text'}},
        ],
    },
    {
        'key': 'scan-follow-up',
        'name': 'Follow up a finished scan',
        'description': 'When a scan finishes, mark new high and critical findings for triage and tell you how many there are.',
        'requires': ['A scan'],
        'triggers': [{'kind': 'event', 'event': 'scan.completed'}],
        'steps': [
            {'id': 'new', 'kind': 'findings.select', 'params': {'statuses': ['new']}},
            {'id': 'severe', 'kind': 'findings.minimum', 'params': {'minimum': 'high'}, 'inputs': {'findings': 'new.findings'}},
            {'id': 'triage', 'kind': 'findings.set_status', 'params': {'status': 'triaging'}, 'inputs': {'findings': 'severe.findings'}, 'retries': 1},
            {'id': 'count', 'kind': 'findings.summarize', 'inputs': {'findings': 'severe.findings'}},
            {'id': 'tell', 'kind': 'notify', 'params': {'title': 'Severe findings after a scan'}, 'inputs': {'text': 'count.text'}},
        ],
    },
    {
        'key': 'validated-report',
        'name': 'Report validated findings',
        'description': 'Prepare a bug bounty report draft from the validated findings for you to review.',
        'requires': ['Validated findings'],
        'triggers': [{'kind': 'manual'}],
        'steps': [
            {'id': 'validated', 'kind': 'findings.select', 'params': {'statuses': ['validated']}},
            {'id': 'report', 'kind': 'report.create', 'params': {'title': 'Validated findings', 'template': 'bug_bounty'}, 'inputs': {'findings': 'validated.findings'}},
            {'id': 'tell', 'kind': 'notify', 'params': {'title': 'A report draft is ready to review'}},
        ],
    },
    {
        'key': 'scan-on-request',
        'name': 'Scan and summarize',
        'description': 'Start a scan of a target you name (after you approve the step), then summarize the new findings.',
        'requires': ['A target in scope'],
        'triggers': [{'kind': 'manual'}],
        'steps': [
            {'id': 'scan', 'kind': 'scan.start', 'params': {'target': 'example.com'}},
            {'id': 'new', 'kind': 'findings.select', 'params': {'statuses': ['new']}},
            {'id': 'count', 'kind': 'findings.summarize', 'inputs': {'findings': 'new.findings'}},
        ],
    },
]


def templates() -> List[TemplateRead]:
    return [
        TemplateRead(
            key = item['key'], name = item['name'], description = item['description'],
            capabilities = sorted({step['kind'] for step in item['steps']}), provenance = PROVENANCE,
            requires = item['requires'], steps = item['steps'], triggers = item['triggers'],
        )
        for item in TEMPLATES
    ]


def template(key: str) -> Dict[str, Any]:
    return next((item for item in TEMPLATES if item['key'] == key), {})
