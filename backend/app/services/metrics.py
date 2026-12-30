"""
Prometheus metrics of a running Phantom (`docs/reference/diagnostics.md`,
Metrics).

A small set of gauges in the text exposition format: build, uptime, the
scan workers and queue, the proxy, open findings by severity, webhook
deliveries by status and audit rows waiting for their seal. Counts are
taken when scraped; nothing about targets, hosts or content is exposed,
only totals.
"""

import time

from typing import Any, Dict, List, Tuple

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.findings.remediation import CLOSED
from app.models import AgentAudit, Finding, FindingStatus, Scan, Severity
from app.models.audit_seal import AuditSeal
from app.models.webhook import WebhookDelivery


STARTED = time.time()


def line(name: str, value: float, labels: Dict[str, str] = None) -> str:
    """
    One sample.
    """

    if labels:
        inner = ','.join(f'{key}="{str(item).replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"' for key, item in labels.items())

        return f'{name}{{{inner}}} {value:g}'

    return f'{name} {value:g}'


def family(name: str, help_text: str, samples: List[Tuple[Dict[str, str], float]]) -> List[str]:
    """
    One metric with its help and type lines.
    """

    return [f'# HELP {name} {help_text}', f'# TYPE {name} gauge', *(line(name, value, labels) for labels, value in samples)]


async def exposition(session: AsyncSession, container: Any) -> str:
    """
    The metrics in Prometheus text format.
    """

    workers = container.runner.health() if getattr(container, 'runner', None) is not None else {}
    proxy = container.proxy.status() if getattr(container, 'proxy', None) is not None else None

    jobs = container.background.status() if getattr(container, 'background', None) is not None else []

    scans = dict((await session.execute(select(Scan.status, func.count()).group_by(Scan.status))).all())
    open_findings = dict((await session.execute(
        select(Finding.severity, func.count()).where(Finding.status.not_in(CLOSED | {FindingStatus.SUSPECTED})).group_by(Finding.severity)
    )).all())
    deliveries = dict((await session.execute(select(WebhookDelivery.status, func.count()).group_by(WebhookDelivery.status))).all())
    sealed_to = (await session.execute(select(func.max(AuditSeal.to_id)))).scalar_one_or_none() or 0
    unsealed = (await session.execute(select(func.count()).select_from(AgentAudit).where(AgentAudit.id > sealed_to))).scalar_one()

    lines: List[str] = []
    lines += family('phantom_info', 'Phantom build.', [({'version': str(container.settings.VERSION)}, 1)])
    lines += family('phantom_uptime_seconds', 'Seconds since the process started.', [({}, round(time.time() - STARTED, 1))])
    lines += family('phantom_scan_workers', 'Scan workers configured and alive.', [({'state': 'configured'}, workers.get('workers', 0)), ({'state': 'alive'}, workers.get('alive', 0))])
    lines += family('phantom_scan_queue', 'Scans queued and running in the runner.', [({'state': 'queued'}, workers.get('queued', 0)), ({'state': 'running'}, workers.get('running', 0))])
    lines += family('phantom_background_jobs', 'Background jobs by state.', [({'state': 'configured'}, len(jobs)), ({'state': 'alive'}, sum(job['alive'] for job in jobs))])
    lines += family('phantom_background_job_restarts', 'Times each background job ended and was started again.', [({'job': job['name']}, job['restarts']) for job in jobs])
    lines += family('phantom_scans', 'Stored scans by status.', [({'status': getattr(status, 'value', str(status))}, count) for status, count in sorted(scans.items(), key=lambda item: str(item[0]))])
    lines += family('phantom_proxy_running', 'Whether the intercepting proxy listens.', [({}, 1 if proxy is not None and getattr(proxy, 'running', False) else 0)])
    lines += family('phantom_findings_open', 'Open findings by severity.', [({'severity': severity.value}, open_findings.get(severity, 0)) for severity in Severity])
    lines += family('phantom_webhook_deliveries', 'Kept webhook deliveries by status.', [({'status': status}, deliveries.get(status, 0)) for status in ('pending', 'delivered', 'failed')])
    lines += family('phantom_audit_unsealed_rows', 'Audit rows written since the last seal.', [({}, unsealed)])

    return '\n'.join(lines) + '\n'
