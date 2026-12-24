"""
Finding use cases: manual recording, triage and engine-produced findings.
"""

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from app.core.findings.remediation import CLOSED, MAX_ACCEPTANCE_DAYS, STARTS_CLOCK, due_for
from app.config import settings
from app.core.agents.context import in_agent_call
from app.core.exceptions import InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.findings.cvss import VectorError, score_vector, severity_of
from app.core.findings.normalize import CONFIDENCE, normal_cwe, normal_title
from app.core.reports.severity import rank
from app.models import AnnotationKind, Finding, FindingEvent, FindingStatus, Severity, Vault
from app.repositories import AnnotationRepository, FileAttachmentRepository, FindingFilter, FindingRepository
from app.schemas.finding import FindingBatch, FindingCreate, FindingEventRead, FindingRead, FindingUpdate, RiskAcceptance
from app.services.base import BaseService
from app.services.target_service import TargetService



@dataclass(frozen=True)
class EngineRecord:
    """
    Outcome of recording an engine finding.

    Attributes:
        finding: The new or re-confirmed finding, or None when a match was
            seen but should not count (already dismissed as resolved,
            a duplicate, a false positive or won't-fix).
        created: True only when a brand-new finding was persisted.
        confirmed: True when the scan observed a live weakness this run,
            whether it was created now or already tracked and still open.
    """

    finding:   Optional[FindingRead]
    created:   bool
    confirmed: bool


def rated(score: Optional[str], otherwise: Severity) -> Severity:
    """
    The severity a CVSS score stands for, so nobody has to set it by hand;
    without a score, the one it had.
    """

    return Severity(severity_of(float(score))) if score not in (None, '') else otherwise


def cvss_columns(vector: Optional[str], score: Optional[str]) -> Dict[str, Any]:
    """
    The CVSS columns for a vector and an optional score: v3.1 computed,
    v4.0 as provided; no vector clears them (a lone score stays a plain
    note with no version).

    Raises:
        InvalidValueError: Invalid vector, or a score it contradicts.
    """

    if vector is None:
        return {'cvss_vector': None, 'cvss_version': None, 'cvss_source': None, 'cvss_score': score}

    try:
        provided = float(score) if score not in (None, '') else None

    except ValueError as error:
        raise InvalidValueError('cvss_score must be a number', details={'field': 'cvss_score'}) from error

    try:
        version, value, source = score_vector(vector, provided)

    except VectorError as error:
        raise InvalidValueError(str(error), details={'field': 'cvss_vector'}) from error

    return {'cvss_vector': vector, 'cvss_version': version, 'cvss_source': source, 'cvss_score': f'{value:.1f}'}


TRACKED = (('status', 'status'), ('severity', 'severity'), ('cvss', 'cvss_vector'), ('rationale', 'severity_rationale'), ('assignee', 'assignee'), ('confidence', 'confidence'), ('due', 'remediation_due'))


def shown(value: Any) -> Optional[str]:
    if value is None:
        return None

    return str(getattr(value, 'value', value))[:500]


def cvss_text(vector: Optional[str], score: Optional[str]) -> Optional[str]:
    if vector is None and score is None:
        return None

    return f'{score or "?"} {vector or ""}'.strip()


def history_rows(finding: Finding, changes: Dict[str, Any]) -> List[FindingEvent]:
    """
    The history rows of applying `changes` to `finding`, before it is
    changed: one per tracked field whose value really changes.
    """

    actor = 'agent' if in_agent_call() else 'user'
    rows: List[FindingEvent] = []

    for field, column in TRACKED:
        if column not in changes and not (field == 'cvss' and 'cvss_score' in changes):
            continue

        if field == 'cvss':
            before = cvss_text(finding.cvss_vector, finding.cvss_score)
            after = cvss_text(changes.get('cvss_vector', finding.cvss_vector), changes.get('cvss_score', finding.cvss_score))
        else:
            before, after = shown(getattr(finding, column)), shown(changes[column])

        if before != after:
            rows.append(FindingEvent(finding_id=finding.id, field=field, before=before, after=after, actor=actor))

    return rows


def scope_values(vault: Optional[Vault], url: Optional[str]) -> Dict[str, Any]:
    """
    The vault scope in effect as a finding is recorded: its policy
    version, its rules, and whether the affected URL was in scope then
    (None without a URL).
    """

    if vault is None:
        return {}

    return {
        'scope_version': vault.policy_version,
        'scope_rules':   vault.effective_scope,
        'scope_in':      vault.scope.allows(url) if url else None,
    }


class FindingService(BaseService):
    """
    Record and triage findings.
    """

    @property
    def findings(self) -> FindingRepository:
        """
        Finding repository bound to this unit of work.
        """

        return FindingRepository(self.session)

    @staticmethod
    def serialize(finding: Finding) -> FindingRead:
        """
        Serialise a finding whose target is loaded.

        Args:
            finding: Finding entity.

        Returns:
            API representation.
        """

        identifier = finding.target.identifier if finding.target is not None else None

        return FindingRead.model_validate(finding).model_copy(update={'target_identifier': identifier})

    async def get(self, vault_id: int, finding_id: int) -> Finding:
        """
        Fetch a finding that belongs to a vault.

        Args:
            vault_id: Owning vault.
            finding_id: Finding primary key.

        Returns:
            The finding with its target loaded.

        Raises:
            NotFoundError: If the finding does not exist in this vault.
        """

        finding = await self.findings.get_with_target(finding_id)

        if finding is None or finding.target.vault_id != vault_id:
            raise NotFoundError('Finding', finding_id)

        return finding

    async def list(self, vault_id: int, criteria: FindingFilter) -> List[FindingRead]:
        """
        List the findings of a vault.

        Args:
            vault_id: Owning vault.
            criteria: Filters.

        Returns:
            Findings, most severe first.
        """

        await self.ensure_vault(vault_id)

        return [self.serialize(f) for f in await self.findings.list_for_vault(vault_id, criteria)]

    async def create(self, vault_id: int, payload: FindingCreate) -> FindingRead:
        """
        Record a finding manually.

        Args:
            vault_id: Owning vault.
            payload: Validated input.

        Returns:
            The created finding.
        """

        await TargetService(self.session, self.bus).get(vault_id, payload.target_id)

        values = {**payload.model_dump(), 'source': 'agent' if in_agent_call() else 'manual', 'app_version': settings.VERSION}
        values.update(scope_values(await self.session.get(Vault, vault_id), payload.affected_url))

        if payload.cvss_vector is not None:
            values.update(cvss_columns(payload.cvss_vector, payload.cvss_score))

            if 'severity' not in payload.model_fields_set:
                values['severity'] = rated(values['cvss_score'], payload.severity)

        finding = await self.findings.create(values)
        await self.commit()

        return await self._announce_created(vault_id, finding.id)

    async def update(self, vault_id: int, finding_id: int, payload: FindingUpdate) -> FindingRead:
        """
        Triage or edit a finding.

        Args:
            vault_id: Owning vault.
            finding_id: Finding primary key.
            payload: Fields to change.

        Returns:
            The updated finding.
        """

        finding = await self.get(vault_id, finding_id)
        changes = payload.model_dump(exclude_unset=True, exclude={'cvss_vector', 'cvss_score'})

        if 'cvss_vector' in payload.model_fields_set:
            changes.update(cvss_columns(payload.cvss_vector, payload.cvss_score))

            if 'severity' not in payload.model_fields_set:
                changes['severity'] = rated(changes['cvss_score'], finding.severity)

        elif 'cvss_score' in payload.model_fields_set:
            changes.update({'cvss_score': payload.cvss_score, 'cvss_vector': None, 'cvss_version': None, 'cvss_source': None})

        if changes.get('status') == FindingStatus.REPORTED and finding.reported_at is None:
            changes['reported_at'] = datetime.now(timezone.utc)

        if 'assignee' in changes:
            changes['assignee'] = changes['assignee'] or None

        if changes.get('status') in STARTS_CLOCK and finding.remediation_due is None and 'remediation_due' not in changes:
            due = due_for(changes.get('severity') or finding.severity, date.today())

            if due is not None:
                changes['remediation_due'] = due

        self.session.add_all(history_rows(finding, changes))
        await self.findings.update(finding, changes)
        await self.commit()

        result = self.serialize(await self.get(vault_id, finding_id))
        await self.announce('finding.updated', result.model_dump(mode='json'), vault_id=vault_id)

        return result

    async def accept_risk(self, vault_id: int, finding_id: int, payload: RiskAcceptance) -> FindingRead:
        """
        Record a risk acceptance (the user only).

        Raises:
            PermissionDeniedError: An agent asked.
            InvalidValueError: The expiry is not in the next year.
        """

        if in_agent_call():
            raise PermissionDeniedError('Only the user can accept a risk')

        today = date.today()

        if not today < payload.until <= today + timedelta(days=MAX_ACCEPTANCE_DAYS):
            raise InvalidValueError(f'An acceptance ends after today and within {MAX_ACCEPTANCE_DAYS} days', details={'field': 'until'})

        finding = await self.get(vault_id, finding_id)
        approver = ' '.join(payload.approved_by.split())

        self.session.add(FindingEvent(finding_id=finding.id, field='risk', before=self.risk_text(finding), after=f'accepted until {payload.until.isoformat()} by {approver}'[:500], actor='user'))
        await self.findings.update(finding, {
            'risk_accepted_reason': payload.reason.strip(),
            'risk_accepted_by':     approver,
            'risk_accepted_until':  payload.until,
            'risk_accepted_at':     datetime.now(timezone.utc),
        })
        await self.commit()

        return await self.changed(vault_id, finding_id)

    async def revoke_risk(self, vault_id: int, finding_id: int) -> FindingRead:
        """
        End a risk acceptance before its expiry (the user only).
        """

        if in_agent_call():
            raise PermissionDeniedError('Only the user can revoke a risk acceptance')

        finding = await self.get(vault_id, finding_id)

        if finding.risk_accepted_until is not None:
            self.session.add(FindingEvent(finding_id=finding.id, field='risk', before=self.risk_text(finding), after='revoked', actor='user'))
            await self.findings.update(finding, {'risk_accepted_reason': None, 'risk_accepted_by': None, 'risk_accepted_until': None, 'risk_accepted_at': None})
            await self.commit()

        return await self.changed(vault_id, finding_id)

    @staticmethod
    def risk_text(finding: Finding) -> Optional[str]:
        """
        The current acceptance as a history value.
        """

        if finding.risk_accepted_until is None:
            return None

        return f'accepted until {finding.risk_accepted_until.isoformat()} by {finding.risk_accepted_by}'[:500]

    async def changed(self, vault_id: int, finding_id: int) -> FindingRead:
        """
        Read a finding back and announce the change.
        """

        result = self.serialize(await self.get(vault_id, finding_id))
        await self.announce('finding.updated', result.model_dump(mode='json'), vault_id=vault_id)

        return result

    async def history(self, vault_id: int, finding_id: int) -> List[FindingEventRead]:
        """
        A finding's changes of status, severity, CVSS and rationale,
        oldest first.
        """

        finding = await self.get(vault_id, finding_id)
        rows = (await self.session.execute(select(FindingEvent).where(FindingEvent.finding_id == finding.id).order_by(FindingEvent.id))).scalars().all()

        return [FindingEventRead.model_validate(row) for row in rows]

    async def batch(self, vault_id: int, payload: FindingBatch) -> int:
        """
        Set one status, severity or assignee on many findings of a vault.

        Raises:
            InvalidValueError: Nothing to set.
            NotFoundError: An id is not a finding of this vault.
        """

        assigning = 'assignee' in payload.model_fields_set

        if payload.status is None and payload.severity is None and not assigning:
            raise InvalidValueError('Give a status, a severity or an assignee', details={'field': 'status'})

        rows = [await self.get(vault_id, finding_id) for finding_id in dict.fromkeys(payload.ids)]
        now = datetime.now(timezone.utc)

        for finding in rows:
            changes: Dict[str, Any] = {}

            if payload.status is not None:
                changes['status'] = payload.status

                if payload.status == FindingStatus.REPORTED and finding.reported_at is None:
                    changes['reported_at'] = now

            if payload.severity is not None:
                changes['severity'] = payload.severity

            if assigning:
                changes['assignee'] = payload.assignee or None

            self.session.add_all(history_rows(finding, changes))
            await self.findings.update(finding, changes)

        await self.commit()

        for finding in rows:
            await self.announce('finding.updated', self.serialize(await self.get(vault_id, finding.id)).model_dump(mode='json'), vault_id=vault_id)

        return len(rows)

    async def delete(self, vault_id: int, finding_id: int) -> None:
        """
        Delete a finding with its annotation and file attachments, in one
        transaction.

        Args:
            vault_id: Owning vault.
            finding_id: Finding primary key.
        """

        finding = await self.get(vault_id, finding_id)

        await AnnotationRepository(self.session).forget(AnnotationKind.FINDING, [finding.id])
        await FileAttachmentRepository(self.session).drop_objects(vault_id, 'finding', [finding.id])
        await self.findings.delete(finding)
        await self.commit()

        await self.announce('finding.deleted', {'id': finding_id}, vault_id=vault_id)

    @staticmethod
    def _has_reflection(evidence: Optional[Dict[str, Any]]) -> bool:
        """
        Whether an engine evidence block proves a reflection: an excerpt of
        the response showing an injected value came back.
        """

        return any(match.get('reflection') for match in (evidence or {}).get('matches') or [])

    async def _merge_weakness(self, existing: Finding, values: Dict[str, Any]) -> None:
        """
        Fold a fresh report of a weakness already found at one place into the
        finding that holds it, so one weakness stays one finding but keeps
        the strongest the scan saw: the highest severity, and the report
        that actually shows the response bytes (its evidence, title and
        description, which belong together) over one that only names the
        issue.
        """

        changed = False
        new_severity = str(values.get('severity') or 'info')

        if rank(new_severity) < rank(existing.severity.value):
            existing.severity = Severity(new_severity)
            changed = True

        if not self._has_reflection(existing.evidence) and self._has_reflection(values.get('evidence')):
            existing.evidence = values.get('evidence')
            existing.title = values.get('title') or existing.title
            existing.description = values.get('description') or existing.description
            existing.affected_parameter = values.get('affected_parameter') or existing.affected_parameter
            changed = True

        if not existing.remediation and values.get('remediation'):
            existing.remediation = values['remediation']
            changed = True

        if changed:
            await self.commit()

    async def record_from_engine(
        self,
        vault_id:     int,
        target_id:    int,
        scan_id:      int,
        signature_id: Optional[int],
        values:       Dict[str, Any],
    ) -> EngineRecord:
        """
        Persist a finding produced by a scan engine, de-duplicating.

        A weakness the scan already tracks is not recorded twice; instead
        the existing finding is re-confirmed and re-linked to this scan, so
        every run of the same scan reports the same confirmed findings
        rather than appearing to find nothing on the second run.

        Args:
            vault_id: Owning vault.
            target_id: Scanned target.
            scan_id: Producing scan.
            signature_id: Signature primary key, if a signature matched.
            values: Finding fields (title, severity, affected_url, evidence...).

        Returns:
            An EngineRecord saying whether a finding was created, merely
            re-confirmed, or seen but already dismissed.
        """

        duplicate = await self.findings.find_duplicate(
            target_id    = target_id,
            signature_id = signature_id,
            title        = values['title'],
            affected_url = values.get('affected_url'),
        )

        if duplicate is not None:
            return await self._confirm_existing(vault_id, duplicate, scan_id)

        try:
            weakness = normal_cwe(values.get('cwe_id'))
        except ValueError:
            weakness = None

        if weakness is not None:
            same_weakness = await self.findings.find_weakness_duplicate(
                target_id          = target_id,
                cwe_id             = weakness,
                affected_url       = values.get('affected_url'),
                affected_parameter = values.get('affected_parameter'),
                any_parameter      = signature_id is not None,
            )

            if same_weakness is not None:
                if same_weakness.status not in CLOSED:
                    await self._merge_weakness(same_weakness, values)

                return await self._confirm_existing(vault_id, same_weakness, scan_id)

        finding = await self.findings.create({
            **values,
            **scope_values(await self.session.get(Vault, vault_id), values.get('affected_url')),
            'title':        normal_title(values['title'])[:500],
            'cwe_id':       weakness,
            'source':       'scan',
            'app_version':  settings.VERSION,
            'confidence':   values.get('confidence') if values.get('confidence') in CONFIDENCE else 'firm',
            'target_id':    target_id,
            'scan_id':      scan_id,
            'signature_id': signature_id,
            'severity':     Severity(values.get('severity', Severity.INFO)),
            'status':       FindingStatus.NEW,
        })

        await self.commit()

        created = await self._announce_created(vault_id, finding.id)

        return EngineRecord(finding=created, created=True, confirmed=True)

    async def _confirm_existing(self, vault_id: int, existing: Finding, scan_id: int) -> EngineRecord:
        """
        Re-confirm a weakness the scan already tracks: re-link it to this
        scan so the run reports it again (the earlier scan still lists it
        through what it observed), and count it unless it has been
        dismissed (resolved, duplicate, false positive or won't-fix).

        Args:
            vault_id: Owning vault.
            existing: The finding this match duplicates.
            scan_id: The scan observing it now.

        Returns:
            An EngineRecord for a re-confirmed (not newly created) finding.
        """

        finding_id = existing.id

        if existing.scan_id != scan_id:
            existing.scan_id = scan_id
            await self.commit()

            # Tell live views it changed scan, or a re-scan's result list
            # stays empty while the finding still shows under the old scan.
            await self.announce_updated(vault_id, finding_id)

        fresh = await self.get(vault_id, finding_id)

        if fresh.status in CLOSED:
            return EngineRecord(finding=None, created=False, confirmed=False)

        return EngineRecord(finding=self.serialize(fresh), created=False, confirmed=True)

    async def _announce_created(self, vault_id: int, finding_id: int) -> FindingRead:
        """
        Reload a new finding, publish it and return its representation.

        Args:
            vault_id: Owning vault.
            finding_id: New finding id.

        Returns:
            API representation of the finding.
        """

        result = self.serialize(await self.get(vault_id, finding_id))
        await self.announce('finding.created', result.model_dump(mode='json'), vault_id=vault_id)

        return result

    async def announce_updated(self, vault_id: int, finding_id: int) -> None:
        """
        Publish that a finding changed, so live views pick up the new state
        — above all a re-linked scan id, or a client still shows it under
        the scan that first found it.
        """

        result = self.serialize(await self.get(vault_id, finding_id))
        await self.announce('finding.updated', result.model_dump(mode='json'), vault_id=vault_id)
