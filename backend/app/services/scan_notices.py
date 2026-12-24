"""
Notifications a finished scan raises (`docs/guides/notifications.md`):
new findings, a confirmed regression (an issue observed again on a
finding marked resolved; the finding is not reopened automatically,
retest and reopen it yourself), and a failed scan. Cancelled scans raise
nothing.
"""

from typing import Any, Dict, List

from sqlalchemy import select

from app.core.findings.normalize import normal_title
from app.models import Finding, FindingStatus, Scan, ScanStatus
from app.services.notifications import notify
from app.utils.logger import logger


async def regressions(session: Any, target_id: int, observed: List[Dict[str, Any]]) -> List[Finding]:
    """
    Resolved findings of the target that this scan observed again.
    """

    keys = {(item.get('signature_pk'), normal_title(item.get('title') or '')[:500], item.get('url')) for item in observed}

    if not keys:
        return []

    rows = (await session.execute(select(Finding).where(Finding.target_id == target_id, Finding.status == FindingStatus.RESOLVED))).scalars().all()

    return [row for row in rows if (row.signature_id, row.title, row.affected_url) in keys]


async def notice_scan(session: Any, bus: Any, vault_id: int, scan: Scan, label: str, observed: List[Dict[str, Any]], created: int) -> None:
    """
    Record what a just-finished scan should tell the user; failures here
    never affect the scan.
    """

    try:
        link = f'/scans/{scan.id}'

        if scan.status == ScanStatus.FAILED:
            await notify(session, bus, vault_id, 'scan_failed', f'Scan #{scan.id} of {label} failed', (scan.error_message or '')[:500] or None, link, f'scan-failed:{scan.target_id}')
            return

        if scan.status != ScanStatus.COMPLETED:
            return

        if created:
            await notify(session, bus, vault_id, 'new_findings', f'{created} new finding{"s" if created != 1 else ""} on {label}', f'Scan #{scan.id}', link, f'new-findings:{scan.target_id}')

        for finding in await regressions(session, scan.target_id, observed):
            await notify(session, bus, vault_id, 'regression', f'Regression: {finding.title}', f'Resolved finding observed again by scan #{scan.id} at {finding.affected_url or "-"}. Retest, then reopen it.', f'/findings?finding={finding.id}', f'regression:{finding.id}')
    except Exception:
        logger.exception('Notifications for scan %s failed', scan.id)
