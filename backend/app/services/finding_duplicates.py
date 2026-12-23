"""
Duplicate findings: list candidate groups by their deterministic key,
merge a finding into another (human-reviewed: nothing is merged
automatically) and split it out again.

A merged finding keeps its own data; it is marked `duplicate` and points
at the finding it duplicates, and findings that pointed at it point at
that finding too, so chains stay one level deep. Splitting restores the
status it had before the merge (from its history), else `new`.
"""

from collections import defaultdict
from typing import Dict, List, Optional

from sqlalchemy import select

from app.core.agents.context import in_agent_call
from app.core.exceptions import InvalidValueError
from app.core.findings.dedupe import DuplicateKey, duplicate_key
from app.models import Finding, FindingEvent, FindingStatus
from app.repositories import FindingFilter
from app.schemas.finding import DuplicateGroup, FindingRead
from app.services.finding_service import FindingService, history_rows


class FindingDuplicateService(FindingService):
    """
    Duplicate candidates, merge and split.
    """

    async def groups(self, vault_id: int) -> List[DuplicateGroup]:
        """
        Groups of two or more findings of a vault that share a duplicate
        key and are not merged yet, the oldest first in each group;
        groups ordered by their oldest finding.
        """

        await self.ensure_vault(vault_id)

        rows = await self.findings.list_for_vault(vault_id, FindingFilter())
        buckets: Dict[DuplicateKey, List[Finding]] = defaultdict(list)

        for row in rows:
            if not row.is_duplicate:
                buckets[duplicate_key(row.target_id, row.signature_id, row.title, row.affected_url, row.affected_parameter)].append(row)

        groups = []

        for key, members in buckets.items():
            if len(members) < 2:
                continue

            members.sort(key=lambda item: item.id)
            groups.append(DuplicateGroup(key=key.digest, reason=key.reason, primary_id=members[0].id, findings=[self.serialize(item) for item in members]))

        return sorted(groups, key=lambda group: group.primary_id)

    async def merge(self, vault_id: int, finding_id: int, into_id: int) -> FindingRead:
        """
        Mark a finding as a duplicate of another finding of the vault.

        Raises:
            NotFoundError: Either finding is not in the vault.
            InvalidValueError: The same finding, or `into` is itself a
                duplicate (merge into the finding it duplicates).
        """

        if finding_id == into_id:
            raise InvalidValueError('A finding cannot duplicate itself', details={'field': 'into_id'})

        finding = await self.get(vault_id, finding_id)
        into = await self.get(vault_id, into_id)

        if into.is_duplicate:
            raise InvalidValueError(f'Finding {into_id} is itself a duplicate; merge into finding {into.duplicate_of_id}', details={'field': 'into_id', 'primary_id': into.duplicate_of_id})

        if finding.is_duplicate and finding.duplicate_of_id == into.id:
            return self.serialize(finding)

        changes = {'is_duplicate': True, 'duplicate_of_id': into.id, 'status': FindingStatus.DUPLICATE}

        self.session.add_all(history_rows(finding, changes))
        self.session.add(event(finding, before=reference(finding.duplicate_of_id if finding.is_duplicate else None), after=reference(into.id)))
        await self.findings.update(finding, changes)

        followers = (await self.session.execute(select(Finding).where(Finding.duplicate_of_id == finding.id))).scalars().all()

        for follower in followers:
            self.session.add(event(follower, before=reference(finding.id), after=reference(into.id)))
            await self.findings.update(follower, {'duplicate_of_id': into.id})

        await self.commit()

        return await self.announced(vault_id, [finding.id, *(row.id for row in followers)], finding.id)

    async def split(self, vault_id: int, finding_id: int) -> FindingRead:
        """
        Take a finding out of its duplicate group, back to the status it
        had before the merge.

        Raises:
            NotFoundError: The finding is not in the vault.
            InvalidValueError: It is not marked as a duplicate.
        """

        finding = await self.get(vault_id, finding_id)

        if not finding.is_duplicate:
            raise InvalidValueError('This finding is not marked as a duplicate', details={'field': 'finding_id'})

        changes = {'is_duplicate': False, 'duplicate_of_id': None, 'status': await self.status_before_merge(finding)}

        self.session.add_all(history_rows(finding, changes))
        self.session.add(event(finding, before=reference(finding.duplicate_of_id), after=None))
        await self.findings.update(finding, changes)
        await self.commit()

        return await self.announced(vault_id, [finding.id], finding.id)

    async def status_before_merge(self, finding: Finding) -> FindingStatus:
        """
        The status the finding had when it was last marked duplicate.
        """

        before = (await self.session.execute(
            select(FindingEvent.before)
            .where(FindingEvent.finding_id == finding.id, FindingEvent.field == 'status', FindingEvent.after == FindingStatus.DUPLICATE.value)
            .order_by(FindingEvent.id.desc())
            .limit(1)
        )).scalar_one_or_none()

        try:
            status = FindingStatus(before) if before else FindingStatus.NEW
        except ValueError:
            status = FindingStatus.NEW

        return FindingStatus.NEW if status == FindingStatus.DUPLICATE else status

    async def announced(self, vault_id: int, ids: List[int], wanted: int) -> FindingRead:
        """
        Announce every changed finding; return the one asked about.
        """

        reads = {finding_id: self.serialize(await self.get(vault_id, finding_id)) for finding_id in ids}

        for read in reads.values():
            await self.announce('finding.updated', read.model_dump(mode='json'), vault_id=vault_id)

        return reads[wanted]

def reference(finding_id: Optional[int]) -> Optional[str]:
    return f'#{finding_id}' if finding_id is not None else None


def event(finding: Finding, before: Optional[str], after: Optional[str]) -> FindingEvent:
    """
    A history row for a change of what the finding duplicates.
    """

    return FindingEvent(finding_id=finding.id, field='duplicate', before=before, after=after, actor='agent' if in_agent_call() else 'user')
