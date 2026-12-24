"""
Usage of this installation (`docs/guides/usage.md`).

What Phantom holds and did over a period, so its owner can see what it
consumes: captured exchanges and their recorded sizes, stored body bytes
(content-addressed), file sizes, findings, scans run in the period,
requests sent to targets (counted by the engagement gate) and model tokens
with their estimated cost. Counts are taken when asked; nothing about
targets or content is included.
"""

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AiUsage, EngagementUsage, Finding, ProxyFlow, ResearchFile, Scan
from app.models.flow_blob import FlowBlob
from app.schemas.usage import UsageRead


async def summary(session: AsyncSession, days: int) -> UsageRead:
    """
    What is stored, and what was done over the last `days` days.
    """

    since = datetime.now(timezone.utc) - timedelta(days=days)

    async def one(query: Any) -> Any:
        return (await session.execute(query)).scalar_one() or 0

    return UsageRead(
        days             = days,
        flows            = int(await one(select(func.count(ProxyFlow.id)))),
        traffic_bytes    = int(await one(select(func.coalesce(func.sum(ProxyFlow.request_size), 0) + func.coalesce(func.sum(ProxyFlow.response_size), 0)))),
        body_store_bytes = int(await one(select(func.sum(FlowBlob.size)))),
        file_bytes       = int(await one(select(func.sum(ResearchFile.size)))),
        findings         = int(await one(select(func.count(Finding.id)))),
        scans            = int(await one(select(func.count(Scan.id)).where(Scan.created_at >= since))),
        requests_sent    = int(await one(select(func.sum(EngagementUsage.requests)).where(EngagementUsage.day >= since.date()))),
        model_tokens     = int(await one(select(func.sum(AiUsage.input_tokens + AiUsage.output_tokens)).where(AiUsage.created_at >= since))),
        estimated_cost   = round(float(await one(select(func.sum(AiUsage.estimated_cost)).where(AiUsage.created_at >= since))), 4),
    )
