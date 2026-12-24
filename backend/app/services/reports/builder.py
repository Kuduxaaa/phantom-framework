"""
Building a report from a template and explicitly chosen findings.

The template's sections come first, each with its starter text (the
scope section filled in from the vault's scope); one section per chosen
finding follows the findings overview, most severe first; each chosen
note is embedded by reference before the appendix. Evidence of a finding
is the requests the user chose and, with `auto_evidence`, the requests
referenced by the finding's own text or by notes that reference it.
"""

from typing import Dict, Iterable, List, Optional, Sequence

from sqlalchemy import select

from app.core.agents.context import current_principal, require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidValueError
from app.core.notes.links import LinkKind, distinct_links
from app.core.reports.kinds import SectionKind
from app.core.reports.limits import MAX_EVIDENCE_PER_FINDING
from app.core.reports.severity import rank
from app.core.reports.spec import SCOPE_MARK, TemplateSpec
from app.models import Finding, FindingRequest, Report, Vault
from app.schemas.reports import ReportCreate
from app.services.reports.access import current_actor
from app.services.reports.resolver import ReportResolver


def scope_markdown(vault: Vault) -> str:
    """
    The scope of a vault as Markdown: what is in it and what is out,
    hosts first, then addresses. A vault without a scope names its
    targets' domain alone, since its rules bound nothing.
    """

    domain = [vault.target_domain] if vault.target_domain else []

    if not vault.scope_enabled:
        return f'**In scope**\n\n- `{domain[0]}`' if domain else 'No scope rules are set.'

    rules = vault.scope_rules or {}
    inside = [*(rules.get('in') or []), *(rules.get('in_urls') or [])] or domain
    outside = [*(rules.get('out') or []), *(rules.get('out_urls') or [])]

    parts = ['**In scope**', '\n'.join(f'- `{pattern}`' for pattern in inside)] if inside else []

    if outside:
        parts += ['**Out of scope**', '\n'.join(f'- `{pattern}`' for pattern in outside)]

    return '\n\n'.join(parts) or 'No scope rules are set.'


class ReportBuilder(ReportResolver):
    """
    Check the chosen objects and lay out the sections of a new report.
    """

    async def chosen_findings(self, vault_id: int, ids: Sequence[int]) -> Dict[int, Finding]:
        """
        Findings of the vault by id; an agent needs `findings.read` to
        put one in a report.

        Raises:
            InvalidValueError: An id is not a finding of the vault.
            PermissionDeniedError: An agent without `findings.read`.
        """

        if ids:
            require(Resource.FINDINGS, Action.READ, vault_id)

        found = await self.sources.findings(vault_id, ids)
        missing = [finding_id for finding_id in ids if finding_id not in found]

        if missing:
            raise InvalidValueError('Unknown findings for this workspace', details={'field': 'finding_ids', 'finding_ids': missing})

        return found

    async def check_flows(self, vault_id: int, ids: Iterable[int]) -> None:
        """
        Require requests of the vault's history; an agent needs
        `http_evidence.read` to cite one.

        Raises:
            InvalidValueError: An id is not a request of the vault.
            PermissionDeniedError: An agent without `http_evidence.read`.
        """

        wanted = list(dict.fromkeys(ids))

        if wanted:
            require(Resource.HTTP_EVIDENCE, Action.READ, vault_id)

        found = await self.sources.flows(vault_id, wanted)
        missing = [flow_id for flow_id in wanted if flow_id not in found]

        if missing:
            raise InvalidValueError('Unknown requests for this workspace', details={'field': 'evidence_flow_ids', 'flow_ids': missing})

    async def check_notes(self, vault_id: int, ids: Iterable[int]) -> Dict[int, str]:
        """
        Titles of notes of the vault by id; an agent needs `notes.read` to
        embed one.

        Raises:
            InvalidValueError: An id is not a note of the vault.
            PermissionDeniedError: An agent without `notes.read`.
        """

        wanted = list(dict.fromkeys(ids))

        if wanted:
            require(Resource.NOTES, Action.READ, vault_id)

        found = await self.sources.notes(vault_id, wanted)
        missing = [note_id for note_id in wanted if note_id not in found]

        if missing:
            raise InvalidValueError('Unknown notes for this workspace', details={'field': 'note_ids', 'note_ids': missing})

        return {note_id: title for note_id, (title, _) in found.items()}

    async def discover(self, vault_id: int, finding: Finding, chosen: Sequence[int]) -> List[int]:
        """
        Evidence of a finding: the chosen requests, then those linked to
        it, then those its own text and the notes about it reference, existing ones only, at
        most 20. An agent without `http_evidence.read` gets only what it
        chose, which was checked already.
        """

        principal = current_principal()

        if principal is not None and not principal.allows(Resource.HTTP_EVIDENCE, Action.READ):
            return list(chosen)[:MAX_EVIDENCE_PER_FINDING]

        texts = [finding.description or '', finding.poc or '', finding.remediation or '']
        linked = list((await self.session.execute(select(FindingRequest.flow_id).where(FindingRequest.finding_id == finding.id).order_by(FindingRequest.id))).scalars().all())
        linked += [object_id for text in texts for kind, object_id in distinct_links(text) if kind == LinkKind.FLOW]
        linked += await self.sources.flows_noted_with(vault_id, finding.id, MAX_EVIDENCE_PER_FINDING * 2)

        existing = await self.sources.flows(vault_id, linked)
        merged = list(dict.fromkeys([*chosen, *(flow_id for flow_id in linked if flow_id in existing)]))

        return merged[:MAX_EVIDENCE_PER_FINDING]

    async def lay_out(self, report: Report, vault: Vault, spec: TemplateSpec, payload: ReportCreate) -> None:
        """
        Create the sections of a new report.

        Raises:
            InvalidValueError: A chosen finding, request or note is not in
                the vault, or evidence names a finding not chosen.
        """

        findings = await self.chosen_findings(report.vault_id, payload.finding_ids)
        choices = {choice.finding_id: choice.flow_ids for choice in payload.evidence}
        strays = [finding_id for finding_id in choices if finding_id not in findings]

        if strays:
            raise InvalidValueError('Evidence names findings that are not chosen', details={'field': 'evidence', 'finding_ids': strays})

        await self.check_flows(report.vault_id, [flow_id for ids in choices.values() for flow_id in ids])

        notes = await self.check_notes(report.vault_id, payload.note_ids)
        ordered = sorted(findings.values(), key=lambda item: (rank(item.severity.value), item.id))
        actor = current_actor()
        rows: List[dict] = []

        def add(kind: SectionKind, title: str, body: str, included: bool = True, **links: Optional[int]) -> None:
            """
            Queue one section.
            """

            rows.append({'kind': kind.value, 'title': title[:200], 'body': body, 'included': included, **links})

        for section in spec.sections:
            if section.kind == SectionKind.APPENDIX:
                for note_id in payload.note_ids:
                    add(SectionKind.CUSTOM, notes[note_id], '', note_id=note_id)

            body = section.body.replace(SCOPE_MARK, scope_markdown(vault)) if SCOPE_MARK in section.body else section.body
            add(section.kind, section.title, body, section.included)

            if section.kind == SectionKind.FINDINGS:
                for finding in ordered:
                    chosen = choices.get(finding.id, [])
                    evidence = await self.discover(report.vault_id, finding, chosen) if payload.auto_evidence else list(chosen)

                    rows.append({
                        'kind':              SectionKind.FINDING.value,
                        'title':             finding.title[:200],
                        'body':              '',
                        'included':          True,
                        'finding_id':        finding.id,
                        'evidence_flow_ids': evidence,
                    })

        if not any(section.kind == SectionKind.APPENDIX for section in spec.sections):
            for note_id in payload.note_ids:
                add(SectionKind.CUSTOM, notes[note_id], '', note_id=note_id)

        for position, values in enumerate(rows):
            await self.sections.create({'evidence_flow_ids': [], **values, 'report_id': report.id, 'position': position, 'actor': actor})
