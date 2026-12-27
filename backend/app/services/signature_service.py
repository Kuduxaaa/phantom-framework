"""
Signature use cases.

Templates are always compiled by the engine's parser and validator
(`compile_signature`); this service only maps the compiled definition onto
the database and enforces that built-in signatures stay read-only.
"""

import asyncio

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.core.exceptions import ConflictError, NotFoundError, SignatureInvalidError
from app.core.signatures.compiler import CompiledSignature, compile_signature
from app.models import Signature, SignatureSource, SignatureType
from app.repositories import SignatureRepository
from app.repositories.signature import IMPORTED, OWN, matching
from app.schemas.signature import (
    SignatureBulk,
    SignatureBulkResult,
    SignatureCreate,
    SignatureDetail,
    SignatureGroup,
    SignatureMatch,
    SignaturePage,
    SignatureRead,
    SignatureUpdate,
    ValidationReport,
)
from app.services.signature_history import keep
from app.services.base import BaseService
from app.utils.logger import logger


SEVERITIES = {'info', 'low', 'medium', 'high', 'critical'}

COMMUNITY = 'community'
"""
Folder of the built-in signatures converted from other tools. There are
thousands, so they start off, and their category is the folder inside it.
"""


def is_community(source_path: Optional[str]) -> bool:
    return (source_path or '').startswith(f'{COMMUNITY}/')


def read_templates(templates_dir: Path, known: Dict[str, str]) -> List[Tuple[str, str, Optional[CompiledSignature]]]:
    """
    Every built-in template with its path and compiled form; None for a
    community template that is the same as the known one, which takes
    too long to compile again at every start.
    """

    found = []

    for path in sorted(templates_dir.rglob('*.yaml')):
        relative = path.relative_to(templates_dir).as_posix()
        template = path.read_text(encoding='utf-8')
        same = is_community(relative) and known.get(relative) == template
        found.append((relative, template, None if same else compile_signature(template)))

    return found


def visible(text: str) -> str:
    """
    Text with each null character written as `\\0`: PostgreSQL refuses to
    store one, and a description that names it means the two characters.
    """

    return text.replace('\0', '\\0')


def columns_from_definition(definition: Dict[str, Any], category: Optional[str]) -> Dict[str, Any]:
    """
    Map a compiled signature definition onto Signature columns.

    Args:
        definition: Normalized definition from the compiler.
        category: Category to store (directory name for built-ins).

    Returns:
        Column values.
    """

    metadata = definition.get('metadata') or {}
    severity = str(definition.get('severity', 'info')).lower()

    return {
        'signature_id':       str(definition['id']),
        'name':               visible(str(definition['name'])),
        'signature_type':     SignatureType.VULNERABILITY,
        'version':            str(definition.get('version') or '1.0'),
        'author':             definition.get('author'),
        'description':        visible(definition.get('description') or '').strip() or None,
        'severity':           severity if severity in SEVERITIES else 'info',
        'tags':               list(definition.get('tags') or []),
        'references':         list(definition.get('references') or []),
        'matchers':           definition.get('matchers') or [],
        'extractors':         definition.get('extractors') or [],
        'cve_id':             metadata.get('cve_id'),
        'cwe_id':             metadata.get('cwe_id'),
        'category':           category,
        'signature_metadata': metadata,
    }


class SignatureService(BaseService):
    """
    Manage detection signatures.
    """

    @property
    def signatures(self) -> SignatureRepository:
        """
        Signature repository bound to this unit of work.
        """

        return SignatureRepository(self.session)

    async def get(self, id: int) -> Signature:
        """
        Fetch a signature or fail.

        Args:
            id: Signature primary key.

        Returns:
            The signature.

        Raises:
            NotFoundError: If it does not exist.
        """

        signature = await self.signatures.get(id)

        if signature is None:
            raise NotFoundError('Signature', id)

        return signature

    async def list(
        self,
        search:   Optional[str] = None,
        category: Optional[str] = None,
        source:   Optional[SignatureSource] = None,
        active:   Optional[bool] = None,
    ) -> List[SignatureRead]:
        """
        List signatures.

        Args:
            search: Name or id substring.
            category: Category filter.
            source: Built-in or user.
            active: Active state filter.

        Returns:
            Signature summaries.
        """

        found = await self.signatures.search(search, category, source, active, summary=True)

        return [SignatureRead.model_validate(signature) for signature in found]

    async def page(self, match: SignatureMatch, offset: int, limit: int) -> SignaturePage:
        """
        A part of the library with its counts.

        Args:
            match: Search, filter and group.
            offset: Signatures to skip.
            limit: Most signatures to return.
        """

        conditions = matching(match.search, match.kind, match.group)
        items = await self.signatures.page(conditions, offset, limit)
        library = await self.signatures.groups([])
        groups = await self.signatures.groups(conditions) if conditions else library
        totals = {name: total for name, total, _, _ in library}

        return SignaturePage(
            items  = [SignatureRead.model_validate(item) for item in items],
            total  = sum(total for _, total, _, _ in groups),
            groups = [SignatureGroup(name=name, total=total, active=active, builtin=builtin) for name, total, active, builtin in groups],
            counts = {
                'all':      sum(totals.values()),
                'active':   sum(active for _, _, active, _ in library),
                'custom':   totals.get(OWN, 0),
                'imported': totals.get(IMPORTED, 0),
            },
        )

    def validate(self, template: str) -> ValidationReport:
        """
        Validate a template without saving it.

        Args:
            template: YAML source.

        Returns:
            Validation report from the engine.
        """

        compiled = compile_signature(template)

        return self._report(compiled)

    async def create(self, payload: SignatureCreate) -> SignatureDetail:
        """
        Create a user signature.

        Args:
            payload: YAML template.

        Returns:
            The created signature.

        Raises:
            SignatureInvalidError: If the template does not compile.
            ConflictError: If the template id is already used.
        """

        definition = self._compile_or_raise(payload.template)

        if await self.signatures.get_by_signature_id(str(definition['id'])) is not None:
            raise ConflictError(f'A signature with id "{definition["id"]}" already exists')

        values = columns_from_definition(definition, definition.get('type') or 'custom')

        signature = await self.signatures.create({
            **values,
            'template':  payload.template,
            'source':    SignatureSource.USER,
            'is_active': True,
        })

        await self.commit()

        result = SignatureDetail.model_validate(signature)
        await self.announce('signature.created', result.model_dump(mode='json'))

        return result

    async def update(self, id: int, payload: SignatureUpdate) -> SignatureDetail:
        """
        Edit a signature or toggle it.

        Built-in signatures can only be activated or deactivated.

        Args:
            id: Signature primary key.
            payload: Fields to change.

        Returns:
            The updated signature.
        """

        signature = await self.get(id)
        changes: Dict[str, Any] = {}

        if payload.template is not None:
            if signature.source == SignatureSource.BUILTIN:
                raise ConflictError('Built-in signatures are read-only; duplicate it to make changes')

            if (signature.signature_metadata or {}).get('repository'):
                raise ConflictError('This signature is managed by a template repository; duplicate it to make changes', details={'repository': signature.signature_metadata['repository']})

            definition = self._compile_or_raise(payload.template)
            existing = await self.signatures.get_by_signature_id(str(definition['id']))

            if existing is not None and existing.id != signature.id:
                raise ConflictError(f'A signature with id "{definition["id"]}" already exists')

            changes.update(columns_from_definition(definition, signature.category))
            changes['template'] = payload.template

            await keep(self.session, signature, payload.template)

        if payload.is_active is not None:
            changes['is_active'] = payload.is_active

        await self.signatures.update(signature, changes)
        await self.commit()

        result = SignatureDetail.model_validate(signature)
        await self.announce('signature.updated', result.model_dump(mode='json'))

        return result

    async def delete(self, id: int) -> None:
        """
        Delete a user signature.

        Args:
            id: Signature primary key.

        Raises:
            ConflictError: For built-in signatures.
        """

        signature = await self.get(id)

        if signature.source == SignatureSource.BUILTIN:
            raise ConflictError('Built-in signatures cannot be deleted; deactivate it instead')

        await self.signatures.delete(signature)
        await self.commit()

        await self.announce('signature.deleted', {'id': id})

    async def bulk(self, payload: SignatureBulk) -> SignatureBulkResult:
        """
        Apply one action to many signatures, all of them or none.

        Args:
            payload: Primary keys or a match, and the action.

        Returns:
            How many signatures changed; ones that are gone are ignored.

        Raises:
            ConflictError: A built-in signature is among those to delete.
        """

        if payload.ids is not None:
            conditions = [Signature.id.in_(payload.ids)]

        else:
            conditions = matching(payload.match.search, payload.match.kind, payload.match.group)

        if payload.action == 'delete':
            if await self.signatures.count(*conditions, Signature.source == SignatureSource.BUILTIN):
                raise ConflictError('Built-in signatures cannot be deleted; deactivate them instead')

            changed = await self.signatures.remove(conditions)

        else:
            changed = await self.signatures.switch(conditions, payload.action == 'on')

        await self.commit()

        if changed:
            await self.announce('signatures.changed', {'action': payload.action, 'count': changed})

        return SignatureBulkResult(changed=changed)

    async def sync_builtin(self, templates_dir: Path) -> int:
        """
        Upsert the bundled YAML templates as read-only built-in signatures.

        Templates that fail to compile are skipped and logged. Built-ins whose
        file disappeared are removed. The user's active/inactive choice is
        preserved across syncs. New ones start on, except community ones.

        Args:
            templates_dir: Directory containing *.yaml templates.

        Returns:
            Number of built-in signatures after the sync.
        """

        existing = {s.source_path: s for s in await self.signatures.list_by_source(SignatureSource.BUILTIN)}
        taken = await self.signatures.signature_ids()
        seen = set()
        added = []

        for relative, template, compiled in await asyncio.to_thread(read_templates, templates_dir, {path: item.template for path, item in existing.items()}):
            if compiled is None:
                seen.add(relative)
                continue

            if not compiled.is_valid:
                logger.warning('Skipping invalid built-in template %s: %s', relative, '; '.join(compiled.errors))
                continue

            folders = relative.split('/')[1 if is_community(relative) else 0:-1]
            category = folders[0] if folders else 'general'
            values = columns_from_definition(compiled.definition, category)
            values.update({'template': template, 'source': SignatureSource.BUILTIN, 'source_path': relative})

            signature = existing.get(relative)

            if signature is None:
                if values['signature_id'] in taken:
                    logger.warning('Skipping built-in %s: id "%s" is already used', relative, values['signature_id'])
                    continue

                taken.add(values['signature_id'])
                added.append(Signature(**values, is_active=not is_community(relative)))

            else:
                await keep(self.session, signature, template)
                await self.signatures.update(signature, values)

            seen.add(relative)

        self.session.add_all(added)

        for relative, signature in existing.items():
            if relative not in seen:
                await self.signatures.delete(signature)

        await self.commit()

        return len(seen)

    @staticmethod
    def _report(compiled: CompiledSignature) -> ValidationReport:
        """
        Convert a compilation result into a validation report.

        Args:
            compiled: Compiler output.

        Returns:
            Validation report.
        """

        definition = compiled.definition or {}
        requests = definition.get('requests') or []

        matchers = len(definition.get('matchers') or []) + sum(
            len(request.get('matchers') or []) for request in requests if isinstance(request, dict)
        )

        metadata = {
            'id':       definition.get('id'),
            'name':     definition.get('name'),
            'severity': definition.get('severity'),
            'requests': len(requests),
            'matchers': matchers,
        }

        return ValidationReport(valid=compiled.is_valid, errors=compiled.errors, metadata=metadata)

    @staticmethod
    def _compile_or_raise(template: str) -> Dict[str, Any]:
        """
        Compile a template or raise a domain error.

        Args:
            template: YAML source.

        Returns:
            The compiled definition.

        Raises:
            SignatureInvalidError: If compilation fails.
        """

        compiled = compile_signature(template)

        if not compiled.is_valid:
            raise SignatureInvalidError(compiled.errors)

        return compiled.definition
