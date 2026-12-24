"""
Recon runs as the API returns them.
"""

from app.models import ReconRun
from app.schemas.recon import ReconRead, ReconSummary


def summary(run: ReconRun) -> ReconSummary:
    result = run.result or {}
    pages = (result.get('web') or {}).get('pages') or []

    return ReconSummary(
        id=run.id, host=run.host, port=run.port, active=run.active, status=run.status, actor=run.actor, steps=run.steps, error=run.error, created_at=run.created_at, finished_at=run.finished_at,
        issues     = sum(1 for check in run.checks or [] if check['state'] in ('warn', 'bad')),
        title      = next((page['title'] for page in pages if page.get('title')), None),
        subdomains = (result.get('subdomains') or {}).get('total') or 0,
    )


def full(run: ReconRun) -> ReconRead:
    return ReconRead(**summary(run).model_dump(), result=run.result or {}, checks=run.checks or [])
