"""
Finding queries.
"""

from dataclasses import dataclass, field
from datetime import date
from typing import List, Optional, Sequence

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import selectinload

from app.core.findings.remediation import CLOSED
from app.models import Finding, FindingStatus, Severity, Target
from app.repositories.base import BaseRepository


SEVERITY_RANK = case(
    (Finding.severity == Severity.CRITICAL, 0),
    (Finding.severity == Severity.HIGH, 1),
    (Finding.severity == Severity.MEDIUM, 2),
    (Finding.severity == Severity.LOW, 3),
    else_=4,
)


UNASSIGNED = '-'


@dataclass
class FindingFilter:
    """
    Criteria for listing findings.

    Attributes:
        severities: Keep only these severities (empty means all).
        statuses: Keep only these statuses (empty means all).
        target_id: Restrict to one target.
        search: Case-insensitive substring of title or affected URL.
        assignee: Only findings assigned to this name (case-insensitive);
            `-` keeps the unassigned ones.
        overdue: Only open findings past their remediation due date
            without a risk acceptance in force.
    """

    severities: Sequence[Severity] = field(default_factory=list)
    statuses:   Sequence[FindingStatus] = field(default_factory=list)
    target_id:  Optional[int] = None
    scan_id:    Optional[int] = None
    search:     Optional[str] = None
    assignee:   Optional[str] = None
    overdue:    bool = False


class FindingRepository(BaseRepository[Finding]):
    """
    Data access for findings.
    """

    model = Finding

    async def list_all(self, criteria: FindingFilter) -> List[Finding]:
        """
        List the findings of a workspace, most severe and newest first.

        Args:
            criteria: Filter criteria.

        Returns:
            Matching findings with their target loaded.
        """

        query = (
            select(Finding)
            .join(Target, Finding.target_id == Target.id)
            .options(selectinload(Finding.target))
            .order_by(SEVERITY_RANK, Finding.created_at.desc(), Finding.id.desc())
        )

        if criteria.severities:
            query = query.where(Finding.severity.in_(criteria.severities))

        if criteria.statuses:
            query = query.where(Finding.status.in_(criteria.statuses))

        if criteria.target_id is not None:
            query = query.where(Finding.target_id == criteria.target_id)

        if criteria.scan_id is not None:
            query = query.where(Finding.scan_id == criteria.scan_id)

        if criteria.assignee == UNASSIGNED:
            query = query.where(Finding.assignee.is_(None))

        elif criteria.assignee:
            query = query.where(func.lower(Finding.assignee) == criteria.assignee.strip().lower())

        if criteria.overdue:
            today = date.today()
            query = query.where(
                Finding.remediation_due < today,
                Finding.status.not_in(CLOSED),
                or_(Finding.risk_accepted_until.is_(None), Finding.risk_accepted_until < today),
            )

        if criteria.search:
            text = criteria.search.lower()

            query = query.where(or_(
                func.lower(Finding.title).contains(text, autoescape=True),
                func.lower(Finding.affected_url).contains(text, autoescape=True),
            ))

        return await self.all(query)

    async def get_with_target(self, finding_id: int) -> Optional[Finding]:
        """
        Fetch one finding with its target eagerly loaded.

        Args:
            finding_id: Finding primary key.

        Returns:
            The finding or None.
        """

        query = (
            select(Finding)
            .where(Finding.id == finding_id)
            .options(selectinload(Finding.target))
        )

        result = await self.session.execute(query)

        return result.scalars().first()

    async def find_duplicate(
        self,
        target_id:    int,
        signature_id: Optional[int],
        title:        str,
        affected_url: Optional[str],
    ) -> Optional[Finding]:
        """
        Find an existing finding describing the same issue.

        Args:
            target_id: Target of the new finding.
            signature_id: Signature that produced it, if any.
            title: Finding title.
            affected_url: Affected URL.

        Returns:
            Existing equivalent finding or None.
        """

        query = select(Finding).where(
            Finding.target_id == target_id,
            Finding.signature_id == signature_id,
            Finding.title == title,
            Finding.affected_url == affected_url,
        )

        result = await self.session.execute(query)

        return result.scalars().first()

    async def of_weakness(self, target_id: int, cwe_id: Optional[str]) -> List[Finding]:
        """
        The findings of one weakness on a target that are not merged into
        another, the oldest first.

        Args:
            target_id: The target.
            cwe_id: Normalised CWE, or None for findings without one.

        Returns:
            Matching findings.
        """

        query = select(Finding).where(Finding.target_id == target_id, Finding.cwe_id == cwe_id, Finding.is_duplicate.is_(False)).order_by(Finding.id)

        return list((await self.session.execute(query)).scalars().all())

    async def find_weakness_duplicate(
        self,
        target_id:          int,
        cwe_id:             str,
        affected_url:       Optional[str],
        affected_parameter: Optional[str],
        any_parameter:      bool = False,
        prefer_open:        bool = False,
    ) -> Optional[Finding]:
        """
        Find an existing finding of the same weakness at the same place,
        whatever signature produced it, so several signatures for one
        weakness (for example different XSS payloads at one URL) collapse
        to a single finding instead of a cluster.

        Args:
            target_id: Target of the new finding.
            cwe_id: Normalised CWE of the new finding.
            affected_url: Affected URL.
            affected_parameter: Affected parameter, if any.
            any_parameter: Whether the parameter is left out. Signatures
                stop at their first match, so which parameter of a page
                they name depends on timing and must not change the count.
            prefer_open: Return an open finding before a closed one, else
                simply the oldest.

        Returns:
            Existing equivalent finding or None.
        """

        query = select(Finding).where(
            Finding.target_id == target_id,
            Finding.cwe_id == cwe_id,
            Finding.affected_url == affected_url,
        )

        if not any_parameter:
            query = query.where(Finding.affected_parameter == affected_parameter)

        if prefer_open:
            query = query.order_by(Finding.status.in_(CLOSED))

        result = await self.session.execute(query.order_by(Finding.id))

        return result.scalars().first()
