"""
Finding tools: record, triage and remove vulnerabilities.

Findings pass through the MCP redaction policy: credentials in the
description, affected URL, PoC and evidence are masked unless revealed.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

from app.core.access.claims import UNPROVEN, claims_access, shows_access
from app.core.agents.permissions import Action, Resource
from app.models import FindingStatus, Severity
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import FindingId, TargetId
from app.repositories import FindingFilter
from app.services.finding_duplicates import FindingDuplicateService
from app.services.finding_requests import FindingRequestService
from app.schemas.finding import FindingBatch, FindingCreate, FindingUpdate


Text = Annotated[Optional[str], Field(description='Markdown text.')]

SUMMARY_CHARS = 200


async def unproven(requests: FindingRequestService, flow_ids: List[int], cwe_id: Optional[str], title: Optional[str], confidence: Optional[str]) -> bool:
    """
    Whether an agent is surer of an access control claim than the linked
    requests allow.
    """

    if confidence == 'tentative' or not claims_access(cwe_id, title):
        return False

    return not shows_access([await requests.flow(flow_id) for flow_id in flow_ids], cwe_id)


def finding_row(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    A finding reduced to list fields: identity, triage and place, plus a
    short description preview, so a list of findings stays small. The full
    evidence, PoC and remediation are read with finding_get.
    """

    description = (record.get('description') or '').strip()
    summary = description[:SUMMARY_CHARS].rstrip() + ('...' if len(description) > SUMMARY_CHARS else '')

    return {
        'id':                 record.get('id'),
        'target_id':          record.get('target_id'),
        'target_identifier':  record.get('target_identifier'),
        'scan_id':            record.get('scan_id'),
        'title':              record.get('title'),
        'severity':           record.get('severity'),
        'status':             record.get('status'),
        'confidence':         record.get('confidence'),
        'cwe_id':             record.get('cwe_id'),
        'affected_url':       record.get('affected_url'),
        'affected_parameter': record.get('affected_parameter'),
        'is_duplicate':       record.get('is_duplicate'),
        'duplicate_of_id':    record.get('duplicate_of_id'),
        'summary':            summary,
    }


def register(toolkit: Toolkit) -> None:
    """
    Register the finding tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('finding_list', requires=(Resource.FINDINGS, Action.READ), read_only=True)
    async def finding_list(
        severity:  Annotated[Optional[List[Severity]], Field(description='Only these severities.')] = None,
        status:    Annotated[Optional[List[FindingStatus]], Field(description='Only these triage states.')] = None,
        target_id: Annotated[Optional[int], Field(description='Only findings of this target.')] = None,
        search:    Annotated[Optional[str], Field(description='Title or URL substring.', max_length=255)] = None,
        assignee:  Annotated[Optional[str], Field(description='Only findings assigned to this name; "-" for unassigned ones.', max_length=80)] = None,
    ) -> List[Dict[str, Any]]:
        """
        List the findings of a workspace, most severe first.

        Includes findings reported by scans and recorded manually.

        Each row is a summary: id, target_id, target_identifier, scan_id,
        title, severity, status, confidence, cwe_id, affected_url,
        affected_parameter, is_duplicate, duplicate_of_id and a short
        description preview. The whole list stays small so a large workspace
        is not truncated; read a finding's full evidence, PoC and
        remediation with finding_get.

        Returns:
            [{id, target_id, target_identifier, scan_id, title, severity,
            status, confidence, cwe_id, affected_url, affected_parameter,
            is_duplicate, duplicate_of_id, summary}].
        """

        criteria = FindingFilter(
            severities = severity or [],
            statuses   = status or [],
            target_id  = target_id,
            search     = search,
            assignee   = assignee,
        )

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            return [finding_row(record) for record in disclosure.findings(await services.findings.list(criteria))]

    @toolkit.tool('finding_get', requires=(Resource.FINDINGS, Action.READ), read_only=True)
    async def finding_get(finding_id: FindingId, reveal_secrets: RevealSecrets = None) -> Dict[str, Any]:
        """
        Get one finding with its evidence.

        Returns:
            Finding, plus `redacted`.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        async with toolkit.services() as services:
            finding = services.findings.serialize(await services.findings.get(finding_id))

        return {**disclosure.finding(finding), **disclosure.marker}

    @toolkit.tool('finding_create', requires=(Resource.FINDINGS, Action.CREATE))
    async def finding_create(
        target_id:          TargetId,
        title:              Annotated[str, Field(description='Short title, e.g. "Reflected XSS in q".')],
        severity:           Annotated[Optional[Severity], Field(description='Severity. With a cvss_vector it follows the vector\'s band (so it never contradicts the score); without one, left out it is info.')] = None,
        description:        Text = None,
        affected_url:       Annotated[Optional[str], Field(description='Affected URL.')] = None,
        affected_parameter: Annotated[Optional[str], Field(description='Affected parameter name.')] = None,
        poc:                Annotated[Optional[str], Field(description='Proof of concept / reproduction steps.')] = None,
        remediation:        Text = None,
        cvss_score:         Annotated[Optional[str], Field(description='CVSS score; required with a v4.0 vector, checked against a v3.1 one.')] = None,
        cvss_vector:        Annotated[Optional[str], Field(description='CVSS base vector, e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"; a v3.1 score is computed from it.')] = None,
        cwe_id:             Annotated[Optional[str], Field(description='CWE id, e.g. "CWE-79".')] = None,
        cve_id:             Annotated[Optional[str], Field(description='CVE id, e.g. "CVE-2024-12345".')] = None,
        confidence:         Annotated[Optional[Literal['tentative', 'firm', 'certain']], Field(description='How sure the evidence is; default firm.')] = None,
        severity_rationale: Annotated[Optional[str], Field(description='Why this severity: the evidence and impact it rests on.', max_length=100_000)] = None,
        flow_ids:           Annotated[Optional[List[int]], Field(description='Requests of the workspace history that show the issue, linked as its evidence; reports take them first.', max_length=20)] = None,
    ) -> Dict[str, Any]:
        """
        Record a finding manually on a target of the workspace.

        The finding starts in status "new". Use finding_update to triage it.

        Returns:
            The created finding, `linked_flow_ids`: the requests now linked
            as its evidence, and `possible_duplicates`: ids of findings
            already recorded for the same weakness and place, if any. An
            access control finding whose requests do not show two accounts
            is saved as tentative, with `confidence_note` saying why.
        """

        payload = FindingCreate.model_validate({
            key: value
            for key, value in {
                'target_id':          target_id,
                'title':              title,
                'severity':           severity,
                'description':        description,
                'affected_url':       affected_url,
                'affected_parameter': affected_parameter,
                'poc':                poc,
                'remediation':        remediation,
                'cvss_score':         cvss_score,
                'cvss_vector':        cvss_vector,
                'cwe_id':             cwe_id,
                'cve_id':             cve_id,
                'confidence':         confidence,
                'severity_rationale': severity_rationale,
            }.items()
            if value is not None
        })

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            requests = FindingRequestService(services.findings.session, services.findings.bus)
            shown = list(dict.fromkeys(flow_ids or []))

            for flow_id in shown:
                await requests.flow(flow_id)

            doubtful = await unproven(requests, shown, cwe_id, title, confidence)

            if doubtful:
                payload = payload.model_copy(update={'confidence': 'tentative'})

            created = await services.findings.create(payload)

            for flow_id in shown:
                await requests.link(created.id, flow_id, None)

            alike = await services.findings.alike(created.id)

        return {**disclosure.finding(created), 'linked_flow_ids': shown, **({'possible_duplicates': alike} if alike else {}), **({'confidence_note': UNPROVEN} if doubtful else {})}

    @toolkit.tool('finding_update', requires=(Resource.FINDINGS, Action.UPDATE), idempotent=True)
    async def finding_update(
        finding_id:    FindingId,
        status:        Annotated[Optional[FindingStatus], Field(description='New triage state.')] = None,
        severity:      Annotated[Optional[Severity], Field(description='New severity; with a cvss_vector (set now or already stored) it follows the vector\'s band, so it never contradicts the score.')] = None,
        title:         Annotated[Optional[str], Field(description='New title.')] = None,
        description:   Text = None,
        remediation:   Text = None,
        poc:           Annotated[Optional[str], Field(description='New proof of concept / notes.')] = None,
        bounty_amount: Annotated[Optional[int], Field(description='Awarded bounty.', ge=0)] = None,
        cvss_vector:   Annotated[Optional[str], Field(description='CVSS base vector; a v3.1 score is computed, a v4.0 one needs cvss_score.')] = None,
        cvss_score:    Annotated[Optional[str], Field(description='CVSS score for a v4.0 vector.')] = None,
        severity_rationale: Annotated[Optional[str], Field(description='Why this severity: the evidence and impact it rests on.', max_length=100_000)] = None,
        assignee:      Annotated[Optional[str], Field(description='Who works on it (a name); an empty string unassigns.', max_length=80)] = None,
        confidence:    Annotated[Optional[Literal['tentative', 'firm', 'certain']], Field(description='How sure the evidence is.')] = None,
    ) -> Dict[str, Any]:
        """
        Triage or edit a finding; omitted arguments keep their value.

        Setting status "reported" records the report time once.

        Returns:
            The updated finding. An access control finding whose linked
            requests do not show two accounts stays tentative, with
            `confidence_note` saying why.
        """

        changes = {
            key: value
            for key, value in {
                'status':        status,
                'severity':      severity,
                'title':         title,
                'description':   description,
                'remediation':   remediation,
                'poc':           poc,
                'bounty_amount': bounty_amount,
                'cvss_vector':   cvss_vector,
                'cvss_score':    cvss_score,
                'severity_rationale': severity_rationale,
                'assignee':      assignee,
                'confidence':    confidence,
            }.items()
            if value is not None
        }

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            doubtful = False

            if confidence is not None:
                requests = FindingRequestService(services.findings.session, services.findings.bus)
                finding = await services.findings.get(finding_id)
                doubtful = await unproven(requests, await requests.ids(finding_id), finding.cwe_id, title or finding.title, confidence)

            if doubtful:
                changes['confidence'] = 'tentative'

            updated = disclosure.finding(await services.findings.update(finding_id, FindingUpdate.model_validate(changes)))

        return {**updated, **({'confidence_note': UNPROVEN} if doubtful else {})}

    @toolkit.tool('finding_history', requires=(Resource.FINDINGS, Action.READ), read_only=True)
    async def finding_history(finding_id: FindingId) -> Dict[str, Any]:
        """
        A finding's changes of status, severity, CVSS and severity rationale, with who made them, oldest first.

        Returns:
            {events: [{field, before, after, actor, created_at}]}.
        """

        async with toolkit.services() as services:
            rows = await services.findings.history(finding_id)

        return {'events': [row.model_dump(mode='json') for row in rows]}

    @toolkit.tool('finding_duplicates', requires=(Resource.FINDINGS, Action.READ), read_only=True)
    async def finding_duplicates() -> Dict[str, Any]:
        """
        Groups of findings that look like duplicates: same target, same signature (or title), same URL ignoring query values, same parameter. Merging is a user decision; suggest it, do not assume it.

        Returns:
            {groups: [{key, reason, primary_id, findings: [Finding]}]}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            groups = await FindingDuplicateService(services.findings.session, services.findings.bus).groups()

        return {'groups': [{**group.model_dump(mode='json', exclude={'findings'}), 'findings': disclosure.findings(group.findings)} for group in groups]}

    @toolkit.tool('finding_request_link', requires=(Resource.FINDINGS, Action.UPDATE), idempotent=True)
    async def finding_request_link(
        finding_id: FindingId,
        flow_id:    Annotated[int, Field(description='A request of the workspace history (from flow_list) that shows the issue.')],
        note:       Annotated[Optional[str], Field(description='What the request shows, up to 200 characters.', max_length=200)] = None,
    ) -> Dict[str, Any]:
        """
        Link a request of the HTTP history to a finding as its evidence; linking again updates the note. Report Studio takes linked requests first.

        Returns:
            {requests: [{flow_id, note, actor, method, url, status_code, linked_at, captured_at}]}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            rows = await FindingRequestService(services.findings.session, services.findings.bus).link(finding_id, flow_id, note)

        return {**disclosure.reports({'requests': [row.model_dump(mode='json') for row in rows]}), **disclosure.marker}

    @toolkit.tool('finding_batch_update', requires=(Resource.FINDINGS, Action.UPDATE), idempotent=True)
    async def finding_batch_update(
        ids:      Annotated[List[int], Field(min_length=1, max_length=500, description='Finding ids of this workspace.')],
        status:   Annotated[Optional[FindingStatus], Field(description='Status for all of them.')] = None,
        severity: Annotated[Optional[Severity], Field(description='Severity for all of them.')] = None,
        assignee: Annotated[Optional[str], Field(description='Assign all of them to this name; an empty string unassigns.', max_length=80)] = None,
    ) -> Dict[str, Any]:
        """
        Set one status, severity or assignee on many findings at once (bulk triage).

        Returns:
            {updated}.
        """

        fields = {'ids': ids, 'status': status, 'severity': severity}

        if assignee is not None:
            fields['assignee'] = assignee

        async with toolkit.services() as services:
            return {'updated': await services.findings.batch(FindingBatch(**fields))}

    @toolkit.tool('finding_delete', requires=(Resource.FINDINGS, Action.DELETE), destructive=True)
    async def finding_delete(finding_id: FindingId) -> Dict[str, Any]:
        """
        Delete a finding.

        Returns:
            {deleted: finding_id}.
        """

        async with toolkit.services() as services:
            await services.findings.delete(finding_id)

        return {'deleted': finding_id}
