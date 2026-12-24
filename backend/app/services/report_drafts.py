"""
Platform report drafts (`docs/guides/programs.md`).

A draft is prepared from a finding: its title, affected asset,
weakness, severity, description and severity rationale start the
fields, and the vault's bug bounty program (if any) is the destination.
Readiness is checked live (`core/bounty/readiness.py`), and the preview
is the Markdown to paste on the platform with the finding's linked
requests and attached files listed as evidence. Phantom never sends a
draft: the user opens the program's submission page, submits there,
and marks the draft handed off, which records only that they said so.
Agents may read and edit drafts with the finding's update grant; marking
one handed off is the user's.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.bounty import report_formats as formats
from app.core.bounty.readiness import readiness, ready
from app.core.scope_patterns import netloc
from app.models import BountyProgram, BountyScopeSnapshot, FileAttachment, Finding, FindingRequest, ProxyFlow, ReportDraft, Target
from app.schemas.report_drafts import CheckRead, DraftHandoff, DraftRead, DraftUpdate
from app.services.agents.access import refuse_agents
from app.services.base import BaseService
from app.services.finding_service import FindingService


EVENT = 'report_draft.updated'

MAX_EVIDENCE_LINES = 20


def submit_url(program: Optional[BountyProgram]) -> Optional[str]:
    """
    Where the user submits a report to the program.
    """

    if program is None:
        return None

    return formats.submit_url(program.provider, program.handle, program.url)


def markdown(draft: ReportDraft, requests: List[Tuple[str, str, Optional[int]]], files: List[str], provider: Optional[str] = None) -> str:
    """
    The report as Markdown to paste on the platform, in that platform's
    sections (`core/bounty/report_formats.py`).
    """

    parts = [f'# {draft.title}', '']
    facts = [line for line in (
        f'**Asset:** {draft.asset}' if draft.asset else '',
        f'**Weakness:** {draft.weakness}' if draft.weakness else '',
        f'**Severity:** {draft.severity}' if draft.severity else '',
    ) if line]

    if facts:
        parts += ['  \n'.join(facts), '']

    bodies = {'summary': draft.summary, 'steps': draft.steps, 'impact': draft.impact}

    for key, heading in formats.template(provider):
        if key == 'evidence':
            if requests or files:
                parts += [f'## {heading}', '']
                parts += [f'- `{method} {url}`' + (f' → {status}' if status else '') for method, url, status in requests[:MAX_EVIDENCE_LINES]]
                parts += [f'- Attached file: {name}' for name in files[:MAX_EVIDENCE_LINES]]
                parts.append('')

            continue

        body = bodies.get(key)

        if body and body.strip():
            parts += [f'## {heading}', '', body.strip(), '']

    return '\n'.join(parts).rstrip() + '\n'


class ReportDraftService(BaseService):
    """
    Prepare, check and hand off platform report drafts.
    """

    async def finding(self, vault_id: int, finding_id: int) -> Finding:
        return await FindingService(self.session, self.bus).get(vault_id, finding_id)

    async def program(self, vault_id: int) -> Optional[BountyProgram]:
        return (await self.session.execute(select(BountyProgram).where(BountyProgram.vault_id == vault_id).order_by(BountyProgram.id).limit(1))).scalar_one_or_none()

    async def scope_items(self, program: Optional[BountyProgram]) -> List[Dict[str, Any]]:
        if program is None:
            return []

        latest = (await self.session.execute(
            select(BountyScopeSnapshot).where(BountyScopeSnapshot.program_id == program.id).order_by(BountyScopeSnapshot.id.desc()).limit(1)
        )).scalar_one_or_none()

        return list(latest.items or []) if latest is not None else []

    async def evidence(self, vault_id: int, finding_id: int) -> Tuple[List[Tuple[str, str, Optional[int]]], List[str]]:
        """
        The finding's linked requests (method, URL, status) and attached
        file names.
        """

        flows = (await self.session.execute(
            select(ProxyFlow.method, ProxyFlow.scheme, ProxyFlow.host, ProxyFlow.port, ProxyFlow.path, ProxyFlow.query, ProxyFlow.status_code)
            .join(FindingRequest, FindingRequest.flow_id == ProxyFlow.id)
            .where(FindingRequest.finding_id == finding_id, ProxyFlow.vault_id == vault_id)
            .order_by(FindingRequest.id)
        )).all()
        requests = []

        for method, scheme, host, port, path, query, status in flows:
            requests.append((method, f'{scheme}://{netloc(scheme, host, port)}{path}{"?" + query if query else ""}', status))

        files = (await self.session.execute(
            select(FileAttachment.name).where(FileAttachment.vault_id == vault_id, FileAttachment.object_kind == 'finding', FileAttachment.object_id == finding_id).order_by(FileAttachment.id)
        )).scalars().all()

        return requests, list(files)

    async def read(self, draft: ReportDraft, finding: Finding) -> DraftRead:
        program = await self.session.get(BountyProgram, draft.program_id) if draft.program_id else None
        requests, files = await self.evidence(draft.vault_id, draft.finding_id)
        program_facts = {'name': program.name, 'provider': program.provider, 'submissions': program.submissions} if program is not None else None
        values = {field: getattr(draft, field) for field in ('title', 'asset', 'weakness', 'severity', 'summary', 'steps', 'impact')}
        checks = readiness(values, program_facts, await self.scope_items(program), len(requests), len(files))

        return DraftRead(
            id                 = draft.id,
            finding_id         = draft.finding_id,
            vault_id           = draft.vault_id,
            program_id         = draft.program_id,
            program_name       = program.name if program is not None else None,
            provider           = program.provider if program is not None else None,
            **values,
            status             = draft.status,
            handed_off_at      = draft.handed_off_at,
            checks             = [CheckRead(id=check.id, ok=check.ok, blocking=check.blocking, message=check.message) for check in checks],
            ready              = ready(checks),
            markdown           = markdown(draft, requests, files, program.provider if program is not None else None),
            submit_url         = submit_url(program),
            external_report_id = finding.external_report_id,
            updated_at         = draft.updated_at,
        )

    async def get(self, vault_id: int, finding_id: int) -> DraftRead:
        """
        The finding's draft, prepared from the finding the first time.
        """

        require(Resource.FINDINGS, Action.READ, vault_id)

        finding = await self.finding(vault_id, finding_id)
        draft = (await self.session.execute(select(ReportDraft).where(ReportDraft.finding_id == finding.id))).scalar_one_or_none()

        if draft is None:
            target = await self.session.get(Target, finding.target_id)
            program = await self.program(vault_id)
            severity = finding.severity.value if hasattr(finding.severity, 'value') else str(finding.severity)
            draft = ReportDraft(
                finding_id = finding.id,
                vault_id   = vault_id,
                program_id = program.id if program is not None else None,
                title      = finding.title[:300],
                asset      = finding.affected_url or (target.identifier if target is not None else None),
                weakness   = finding.cwe_id,
                severity   = severity.lower() if severity and severity.lower() != 'info' else 'none',
                summary    = finding.description,
                steps      = None,
                impact     = finding.severity_rationale,
            )
            self.session.add(draft)
            await self.commit()
            await self.session.refresh(draft)

        return await self.read(draft, finding)

    async def update(self, vault_id: int, finding_id: int, payload: DraftUpdate) -> DraftRead:
        """
        Change a draft's fields.
        """

        require(Resource.FINDINGS, Action.UPDATE, vault_id)

        await self.get(vault_id, finding_id)

        finding = await self.finding(vault_id, finding_id)
        draft = (await self.session.execute(select(ReportDraft).where(ReportDraft.finding_id == finding.id))).scalar_one()

        for field in payload.model_fields_set:
            value = getattr(payload, field)

            if field == 'title' and not value:
                continue

            setattr(draft, field, value if value != '' else None)

        await self.commit()
        await self.session.refresh(draft)
        await self.announce(EVENT, {'finding_id': finding_id}, vault_id=vault_id)

        return await self.read(draft, finding)

    async def hand_off(self, vault_id: int, finding_id: int, payload: DraftHandoff) -> DraftRead:
        """
        Record that the user submitted the report on the platform
        themselves (user only). Nothing is sent.
        """

        refuse_agents('report_draft.hand_off')

        await self.get(vault_id, finding_id)

        finding = await self.finding(vault_id, finding_id)
        draft = (await self.session.execute(select(ReportDraft).where(ReportDraft.finding_id == finding.id))).scalar_one()
        draft.status, draft.handed_off_at = 'handed_off', datetime.now(timezone.utc)

        await self.commit()
        await self.session.refresh(draft)
        await self.announce(EVENT, {'finding_id': finding_id}, vault_id=vault_id)

        return await self.read(draft, finding)
