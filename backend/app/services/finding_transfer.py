"""
Finding import and export (`docs/guides/findings.md`, "Import and
export"). Both are user actions: agents neither export nor import.

Export writes the filtered findings as JSON, CSV or SARIF under the
export redaction policy: `redact` masks credentials in every text,
`reveal` keeps them, `ask` needs an explicit choice.

Import reads the same mappings. A row needs a title and a target: its
`target` (an identifier of the workspace), else the host of its URL, else
the default target given with the import; targets are never created by
an import. A row whose duplicate key matches a finding already in the
workspace is counted as existing and not created again. A dry run reports
the same counts without saving.
"""

import asyncio
import json

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

from pydantic import ValidationError
from sqlalchemy import select

from app.config import settings
from app.core.agents.context import in_agent_call
from app.core.exceptions import ConflictError, InvalidStateError, InvalidValueError, PermissionDeniedError
from app.core.findings.dedupe import DuplicateKey, duplicate_key
from app.core.findings.formats import from_csv, from_json, from_sarif, to_csv, to_json, to_sarif
from app.core.findings.formats.sarif import fingerprint as sarif_fingerprint
from app.core.findings.formats.scanners import ADAPTERS
from app.core.findings.formats.source import read_source
from app.core.findings.normalize import CONFIDENCE
from app.core.findings.remediation import CLOSED
from app.core.redaction import redact_data, redact_text
from app.core.redaction.spans import find_secrets
from app.core.redaction.policy import EXPORT_SETTING, export_decision
from app.models import Finding, FindingStatus, Severity, Target, current_workspace
from app.repositories import FindingFilter
from app.schemas.finding import FindingCreate
from app.schemas.finding_transfer import MAX_IMPORT_ROWS, ExportReview, ExportReviewItem, FindingImport, FindingImportResult, ImportPreview, ImportRowError
from app.services.assets.sync_service import AssetSyncService
from app.services.cve_library import CveLibrary
from app.services.dependency_check import dependency_rows, package_rows, sbom_rows
from app.services.finding_service import FindingService, cvss_columns, scope_values
from app.services.route_check import endpoints_on, route_notes
from app.services.setting_service import SettingService
from app.services.version_check import version_rows


TEXTS = ('title', 'description', 'remediation', 'poc', 'affected_url', 'affected_parameter', 'assignee')

SEVERITIES = [item.value for item in reversed(Severity)]

MEDIA = {'json': 'application/json', 'csv': 'text/csv; charset=utf-8', 'sarif': 'application/sarif+json'}


@dataclass(frozen=True)
class FindingExport:
    filename:   str
    media_type: str
    data:       bytes
    count:      int
    redacted:   bool


def user_only(action: str) -> None:
    """
    Refuse an action inside an agent call.

    Raises:
        PermissionDeniedError: The caller is an agent.
    """

    if in_agent_call():
        raise PermissionDeniedError(f'{action} is a user action', details={'action': action})


def record(finding: Finding) -> Dict[str, Any]:
    """
    The flat record of one finding, as every format maps it.
    """

    text = finding.report_text
    return {
        'id':                 finding.id,
        'target':             finding.target.identifier if finding.target is not None else None,
        'title':              text.title,
        'severity':           finding.severity.value,
        'status':             finding.status.value,
        'cvss_score':         finding.cvss_score,
        'cvss_vector':        finding.cvss_vector,
        'cwe_id':             finding.cwe_id,
        'cve_id':             finding.cve_id,
        'affected_url':       finding.affected_url,
        'affected_parameter': finding.affected_parameter,
        'description':        text.description,
        'remediation':        text.remediation,
        'poc':                finding.poc,
        'assignee':           finding.assignee,
        'source':             finding.source,
        'confidence':         finding.confidence,
        'created_at':         finding.created_at.isoformat() if finding.created_at else None,
        'signature':          f'signature-{finding.signature_id}' if finding.signature_id is not None else None,
        'evidence':           finding.evidence or None,
    }


def masked(row: Dict[str, Any]) -> Dict[str, Any]:
    row = dict(row)

    for name in TEXTS:
        if row.get(name):
            row[name] = redact_text(row[name])

    if row.get('evidence'):
        row['evidence'] = redact_data(row['evidence'])

    return row


def choice(value: Any, allowed: Tuple[str, ...], default: str, name: str) -> str:
    text = str(value or default).strip().lower().replace(' ', '_').replace('-', '_')

    if text not in allowed:
        raise ValueError(f'{name} "{value}" is not one of {", ".join(allowed)}')

    return text


class FindingTransferService(FindingService):
    """
    Export and import findings.
    """

    async def redacts(self, reveal: Optional[bool]) -> bool:
        """
        Whether an export masks credentials, from the export policy.

        Raises:
            ConflictError: The policy asks and no choice was given.
            PermissionDeniedError: `reveal=true` while the policy redacts.
        """

        policy = await SettingService(self.session, self.bus).redaction()
        decision = export_decision(policy.export.mode, reveal)

        if decision == 'ask':
            raise ConflictError('Choose whether this export includes secrets', details={'policy': EXPORT_SETTING, 'confirm': 'reveal=true or reveal=false'})

        return decision == 'redact'

    async def export(self, criteria: FindingFilter, format: str, reveal: Optional[bool], version: str, baseline_scan_id: Optional[int] = None) -> FindingExport:
        """
        The filtered findings as a JSON, CSV or SARIF file.

        When `baseline_scan_id` names an earlier scan, a SARIF export marks
        each result `new` or `unchanged` against that scan's findings, so a
        pipeline fails only on what the baseline did not already hold.
        """

        user_only('Exporting findings')

        redact = await self.redacts(reveal)
        rows = [record(finding) for finding in await self.findings.list_all(criteria)]
        rows = [masked(row) for row in rows] if redact else rows
        stamp = f'{datetime.now(timezone.utc):%Y%m%d-%H%M%S}'

        if format == 'csv':
            data = to_csv(rows)
            extension = 'csv'
        elif format == 'sarif':
            baseline = None

            if baseline_scan_id is not None:
                held = await self.findings.list_all(FindingFilter(scan_id=baseline_scan_id))
                baseline = {sarif_fingerprint(record(finding)) for finding in held}

            data = json.dumps(to_sarif(rows, version, baseline=baseline), ensure_ascii=False, indent=2)
            extension = 'sarif'
        else:
            data = to_json(rows, {'exported_at': datetime.now(timezone.utc).isoformat(), 'redacted': redact})
            extension = 'json'

        return FindingExport(f'findings-{stamp}.{extension}', MEDIA[format], data.encode('utf-8'), len(rows), redact)

    async def review(self, criteria: FindingFilter) -> ExportReview:
        """
        Detect credentials in what an export of these findings would
        carry, before anything is exported.
        """

        user_only('Reviewing a finding export')

        policy = await SettingService(self.session, self.bus).redaction()
        rows = [record(finding) for finding in await self.findings.list_all(criteria)]
        by_kind: Dict[str, int] = {}
        by_field: Dict[str, int] = {}
        items: List[ExportReviewItem] = []

        for row in rows:
            kinds: List[str] = []
            fields: List[str] = []

            for name in (*TEXTS, 'evidence'):
                value = row.get(name)
                text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value or '')
                spans = find_secrets(text) if text else []

                if spans:
                    fields.append(name)
                    by_field[name] = by_field.get(name, 0) + len(spans)

                    for span in spans:
                        by_kind[span.kind] = by_kind.get(span.kind, 0) + 1
                        kinds.append(span.kind)

            if fields:
                items.append(ExportReviewItem(id=row['id'], title=str(row['title'])[:200], fields=fields, kinds=sorted(set(kinds))))

        return ExportReview(findings=len(rows), with_secrets=len(items), by_kind=by_kind, by_field=by_field, items=items[:50], policy=policy.export.mode)

    def parse(self, payload: FindingImport) -> List[Dict[str, Any]]:
        """
        Rows of the import text.

        Raises:
            InvalidValueError: The text is not the declared format, or
                holds too many rows.
        """

        try:
            if payload.format == 'csv':
                rows = from_csv(payload.content)
            elif payload.format == 'sarif':
                rows = from_sarif(json.loads(payload.content))
            elif payload.format in ADAPTERS:
                rows = ADAPTERS[payload.format](payload.content)
            else:
                rows = from_json(payload.content)
        except (ValueError, TypeError) as error:
            raise InvalidValueError(f'Could not read the {payload.format.upper()} text: {error}', details={'field': 'content'}) from error

        if len(rows) > MAX_IMPORT_ROWS:
            raise InvalidValueError(f'At most {MAX_IMPORT_ROWS} findings per import', details={'limit': MAX_IMPORT_ROWS})

        return rows

    async def dependencies(self, payload: FindingImport) -> List[Dict[str, Any]]:
        """
        Rows of the vulnerable packages a lock file pins.

        Raises:
            InvalidValueError: The text is not a lock file.
            InvalidStateError: OSV.dev could not answer.
        """

        try:
            return await dependency_rows(payload.content)
        except (ValueError, TypeError, AttributeError) as error:
            raise InvalidValueError(f'Could not read the lock file: {error}', details={'field': 'content'}) from error

    async def sbom(self, payload: FindingImport) -> List[Dict[str, Any]]:
        """
        Rows of the vulnerable packages a bill of materials names.

        Raises:
            InvalidValueError: The text is not a bill of materials.
            InvalidStateError: OSV.dev could not answer.
        """

        try:
            return await sbom_rows(payload.content)
        except (ValueError, TypeError, AttributeError) as error:
            raise InvalidValueError(f'Could not read the bill of materials: {error}', details={'field': 'content'}) from error

    async def targets(self) -> Dict[str, Target]:
        rows = (await self.session.execute(select(Target))).scalars().all()

        return {row.identifier.strip().lower(): row for row in rows}

    def target_of(self, row: Dict[str, Any], targets: Dict[str, Target], default: Optional[Target]) -> Target:
        named = str(row.get('target') or '').strip().lower()

        if named:
            if named in targets:
                return targets[named]

            raise ValueError(f'No target "{row["target"]}" in this workspace')

        host = (urlsplit(str(row.get('affected_url') or '')).hostname or '').lower()

        if host and host in targets:
            return targets[host]

        if default is not None:
            return default

        raise ValueError('No target: name one in "target", use a URL on a target of this workspace, or choose a default target')

    def values(self, row: Dict[str, Any], target: Target) -> Dict[str, Any]:
        """
        The columns of a new finding from one row.

        Raises:
            ValueError, ValidationError, InvalidValueError: The row does
                not describe a valid finding.
        """

        severities = tuple(item.value for item in Severity)
        statuses = tuple(item.value for item in FindingStatus)
        fields = {name: row.get(name) for name in ('title', 'description', 'affected_url', 'affected_parameter', 'poc', 'remediation', 'cvss_score', 'cvss_vector', 'cve_id')}
        fields = {name: (str(value) if value is not None else None) for name, value in fields.items()}
        fields['cwe_id'] = str(row['cwe_id']) if row.get('cwe_id') else None
        fields['severity'] = choice(row.get('severity'), severities, 'info', 'severity')

        if not fields['title'] or not fields['title'].strip():
            raise ValueError('A title is needed')

        created = FindingCreate(target_id=target.id, **fields)
        values = created.model_dump()

        if created.cvss_vector is not None:
            values.update(cvss_columns(created.cvss_vector, created.cvss_score))

        values['status'] = FindingStatus(choice(row.get('status'), statuses, 'new', 'status'))
        values['assignee'] = str(row['assignee']).strip()[:80] if row.get('assignee') else None
        values['source'] = f'import:{row["tool"]}' if row.get('tool') else 'import'
        values['app_version'] = settings.VERSION

        if row.get('code'):
            evidence_code: Dict[str, Any] = {'place': values['affected_url']}

            if row.get('commit'):
                evidence_code['commit'] = row['commit']

            values['evidence'] = {'code': evidence_code}

        values['confidence'] = choice(row.get('confidence'), CONFIDENCE, 'firm', 'confidence')

        if values['status'] == FindingStatus.REPORTED:
            values['reported_at'] = datetime.now(timezone.utc)

        return values

    async def run(self, payload: FindingImport) -> FindingImportResult:
        """
        Import findings, or preview the import (`dry_run`).

        Raises:
            PermissionDeniedError: Inside an agent call.
            InvalidValueError: Unreadable text, too many rows, or a
                default target that is not in the workspace.
        """

        user_only('Importing findings')

        if payload.format == 'dependencies':
            rows = await self.dependencies(payload)
        elif payload.format == 'sbom':
            rows = await self.sbom(payload)
        else:
            rows = self.parse(payload)

        return await self.save(rows, payload.target_id, payload.dry_run)

    async def source(self, data: bytes, target_id: int, dry_run: bool, commit: Optional[str] = None) -> FindingImportResult:
        """
        Record what a project archive holds: credentials left in its code,
        request data in dangerous calls of its Python, PHP, JavaScript and Java, and packages with known vulnerabilities.
        `commit` names the exact commit this came from, for a Git source;
        left out for an uploaded zip, which has no such thing to cite.
        When the archive holds Python Flask/FastAPI or Express routes,
        compares them against what a scan or the proxy has already
        reached on `target_id` and notes a route not yet reached or an
        endpoint that matches none the check found.

        Raises:
            PermissionDeniedError: Inside an agent call.
            InvalidValueError: Not a readable zip archive.
            InvalidStateError: OSV.dev could not answer.
        """

        user_only('Checking source code')

        try:
            found = await asyncio.to_thread(read_source, data, commit)
        except ValueError as error:
            raise InvalidValueError(f'Could not check the source code: {error}', details={'field': 'file'}) from error

        rows = [*(await package_rows(sorted(found.packages)) if found.packages else []), *found.rows]
        notes = [f'{found.checked:,} files checked for secrets, {len(found.packages):,} packages from {found.locks} lock {"file" if found.locks == 1 else "files"}, {found.sboms} bill{"" if found.sboms == 1 else "s"} of materials']

        for language, count in found.analysed.items():
            notes.append(f'{count:,} {language} files checked for injection and unsafe calls')

        for language, count in found.unparsed.items():
            notes.append(f'{count:,} {language} files could not be parsed and were not checked for weak code')

        if not found.locks and not found.sboms:
            notes.append('No lock file or bill of materials with exact versions, so libraries were not checked')

        if found.unread:
            notes.append(f'No exact versions in {", ".join(found.unread[:5])}{" and others" if len(found.unread) > 5 else ""}')

        if found.skipped:
            notes.append(f'{found.skipped:,} files were too large or unreadable and were not checked')

        if found.routes:
            target = await self.session.get(Target, target_id)

            if target is not None:
                notes.extend(route_notes(found.routes, await endpoints_on(self.session, target.identifier)))

        if len(rows) > MAX_IMPORT_ROWS:
            notes.append(f'Only the first {MAX_IMPORT_ROWS:,} of {len(rows):,} results are kept')

        result = await self.save(rows[:MAX_IMPORT_ROWS], target_id, dry_run)

        return result.model_copy(update={'notes': notes})

    async def versions(self, target_id: int, dry_run: bool, inventory: AssetSyncService, library: CveLibrary) -> FindingImportResult:
        """
        Record the known vulnerabilities of the software versions seen on
        a target.

        Raises:
            PermissionDeniedError: Inside an agent call.
            InvalidValueError: The target is not in the workspace.
            InvalidStateError: NVD could not answer.
        """

        user_only('Checking versions')

        target = await self.session.get(Target, target_id)

        if target is None:
            raise InvalidValueError('The target is not in this workspace', details={'field': 'target_id'})

        identifier = target.identifier
        await inventory.sync()

        try:
            exploited = frozenset(await asyncio.to_thread(library.exploited))
        except InvalidStateError:
            exploited = frozenset()

        rows, notes = await version_rows(self.session, identifier, exploited)
        result = await self.save(rows, target_id, dry_run)

        return result.model_copy(update={'notes': notes})

    async def save(self, rows: List[Dict[str, Any]], target_id: Optional[int], dry_run: bool) -> FindingImportResult:
        """
        Create the findings of these rows, or count what would be created.

        Raises:
            InvalidValueError: The default target is not in the workspace.
        """

        targets = await self.targets()
        default = None

        if target_id is not None:
            default = next((target for target in targets.values() if target.id == target_id), None)

            if default is None:
                raise InvalidValueError('The default target is not in this workspace', details={'field': 'target_id'})

        workspace = await current_workspace(self.session)
        known: Set[DuplicateKey] = set()
        standing: Set[DuplicateKey] = set()

        for item in await self.findings.list_all(FindingFilter()):
            identity = duplicate_key(item.target_id, None, item.title, item.affected_url, item.affected_parameter)
            known.add(identity)

            if FindingStatus(item.status) != FindingStatus.RESOLVED:
                standing.add(identity)

        errors: List[ImportRowError] = []
        preview: List[ImportPreview] = []
        fresh: List[Dict[str, Any]] = []
        unknown: List[ImportPreview] = []
        existing = 0

        for number, row in enumerate(rows, start=1):
            try:
                if row.get('tool') and row.get('affected_url') and workspace is not None and not workspace.scope.allows(str(row['affected_url'])):
                    raise ValueError(f'{row["affected_url"]} is outside this workspace\'s scope; results of other scanners are imported only in scope')

                target = self.target_of(row, targets, default)
                values = self.values(row, target)
            except ValidationError as error:
                first = error.errors()[0]
                errors.append(ImportRowError(row=number, reason=f'{".".join(str(part) for part in first["loc"])}: {first["msg"]}'))
                continue
            except (ValueError, InvalidValueError) as error:
                errors.append(ImportRowError(row=number, reason=str(error)))
                continue

            identity = duplicate_key(target.id, None, values['title'], values.get('affected_url'), values.get('affected_parameter'))
            seen = identity in known

            if seen:
                existing += 1
            else:
                known.add(identity)
                fresh.append(values)

            shown = ImportPreview(row=number, title=values['title'][:200], severity=values['severity'], target=target.identifier, existing=seen, returned=seen and identity not in standing)

            if identity not in standing and values['status'] not in CLOSED and values['status'] != FindingStatus.SUSPECTED:
                standing.add(identity)
                unknown.append(shown)

            if len(preview) < 50:
                preview.append(shown)

        if not dry_run and fresh:
            for values in fresh:
                await self.findings.create({**values, **scope_values(workspace, None if 'code' in (values.get('evidence') or {}) else values.get('affected_url'))})

            await self.commit()
            await self.announce('findings.imported', {'created': len(fresh)})

        return FindingImportResult(
            rows        = len(rows),
            valid       = len(fresh) + existing,
            created     = 0 if dry_run else len(fresh),
            existing    = existing,
            errors      = errors[:100],
            error_count = len(errors),
            preview     = preview,
            fresh       = sorted(unknown, key=lambda item: SEVERITIES.index(item.severity))[:100],
            fresh_by_severity = dict(Counter(item.severity for item in unknown)),
            dry_run     = dry_run,
        )
