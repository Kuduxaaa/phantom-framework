"""
Adapters for the results of external scanners (`docs/guides/findings.md`,
"Results of other scanners"). Each adapter turns one tool's report into
the flat finding rows every import uses, plus:

- `tool`: which scanner reported it, kept as the finding's source
  (`import:<tool>`) and named in its description with the template or
  rule, so the finding's origin is never lost;
- the affected URL exactly as the tool reported it, so the import can
  refuse results outside the workspace's scope.

Adapters only read reports; Phantom never runs these tools.
"""

import json

from typing import Any, Callable, Dict, List


SEVERITIES = ('info', 'low', 'medium', 'high', 'critical')

MAX_INSTANCES = 50


def first(value: Any) -> Any:
    if isinstance(value, list):
        return value[0] if value else None

    return value


def from_nuclei(text: str) -> List[Dict[str, Any]]:
    """
    Nuclei JSON lines (`-jsonl`) or a JSON list of results.

    Raises:
        ValueError: Not Nuclei results.
    """

    stripped = text.strip()

    if stripped.startswith('['):
        items = json.loads(stripped)
    else:
        items = [json.loads(line) for line in stripped.splitlines() if line.strip()]

    rows: List[Dict[str, Any]] = []

    for item in items:
        if not isinstance(item, dict) or 'template-id' not in item:
            raise ValueError('Not a Nuclei result: expected "template-id"')

        info = item.get('info') or {}
        classification = info.get('classification') or {}
        severity = str(info.get('severity') or 'info').lower()
        template = item['template-id']
        matcher = item.get('matcher-name')
        cwe = first(classification.get('cwe-id'))
        extracted = item.get('extracted-results') or []

        rows.append({
            'tool':               'nuclei',
            'title':              info.get('name') or template,
            'severity':           severity if severity in SEVERITIES else 'info',
            'affected_url':       item.get('matched-at') or item.get('url') or item.get('host'),
            'cwe_id':             str(cwe).upper() if cwe else None,
            'cve_id':             str(first(classification.get('cve-id'))).upper() if first(classification.get('cve-id')) else None,
            'cvss_vector':        classification.get('cvss-metrics') or None,
            'remediation':        info.get('remediation'),
            'confidence':         'firm',
            'description':        '\n\n'.join(part for part in (
                (info.get('description') or '').strip(),
                f'Reported by Nuclei, template {template}' + (f', matcher {matcher}' if matcher else '') + '.',
                ('Extracted: ' + ', '.join(str(value) for value in extracted[:10])) if extracted else '',
            ) if part),
        })

    return rows


ZAP_RISK = {'0': 'info', '1': 'low', '2': 'medium', '3': 'high'}

ZAP_CONFIDENCE = {'1': 'tentative', '2': 'firm', '3': 'certain', '4': 'certain'}


def from_zap(text: str) -> List[Dict[str, Any]]:
    """
    A ZAP traditional JSON report: one row per alert instance (at most
    `MAX_INSTANCES` per alert). Alerts ZAP marked as false positives
    (confidence 0) are left out.

    Raises:
        ValueError: Not a ZAP report.
    """

    document = json.loads(text)

    if not isinstance(document, dict) or not isinstance(document.get('site'), list):
        raise ValueError('Not a ZAP JSON report: expected "site"')

    rows: List[Dict[str, Any]] = []

    for site in document['site']:
        for alert in (site or {}).get('alerts') or []:
            if str(alert.get('confidence')) == '0':
                continue

            name = alert.get('alert') or alert.get('name') or f'ZAP alert {alert.get("pluginid")}'
            cwe = str(alert.get('cweid') or '')
            instances = (alert.get('instances') or [{'uri': site.get('@name')}])[:MAX_INSTANCES]

            for instance in instances:
                rows.append({
                    'tool':               'zap',
                    'title':              name,
                    'severity':           ZAP_RISK.get(str(alert.get('riskcode')), 'info'),
                    'affected_url':       instance.get('uri') or site.get('@name'),
                    'affected_parameter': instance.get('param') or None,
                    'cwe_id':             f'CWE-{cwe}' if cwe.isdigit() and cwe != '0' else None,
                    'remediation':        strip_tags(alert.get('solution')),
                    'confidence':         ZAP_CONFIDENCE.get(str(alert.get('confidence')), 'firm'),
                    'description':        '\n\n'.join(part for part in (
                        strip_tags(alert.get('desc')),
                        f'Reported by ZAP, rule {alert.get("pluginid") or alert.get("alertRef") or "unknown"}' + (f', {instance.get("method")}' if instance.get('method') else '') + '.',
                        f'Evidence: {instance["evidence"][:500]}' if instance.get('evidence') else '',
                    ) if part),
                })

    return rows


def strip_tags(value: Any) -> str:
    """
    ZAP's HTML paragraphs as plain text.
    """

    text = str(value or '')

    for tag in ('<p>', '</p>', '<br>', '<br/>', '<br />'):
        text = text.replace(tag, '\n')

    return '\n'.join(line.strip() for line in text.splitlines() if line.strip())


ADAPTERS: Dict[str, Callable[[str], List[Dict[str, Any]]]] = {'nuclei': from_nuclei, 'zap': from_zap}
