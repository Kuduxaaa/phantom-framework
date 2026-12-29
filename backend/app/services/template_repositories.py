"""
Template repositories (`docs/guides/signatures.md`, "Template
repositories").

Every step is the user's: agents neither add repositories nor approve
their updates. Adding or checking a repository fetches its bundle over
HTTPS (no redirects, at most 5 MB) and stores it as pending with its
review; nothing is installed until the user approves that exact digest.
Approving installs added templates as signatures, replaces changed ones
(the replaced template stays in the signature's history) and deactivates
removed ones; invalid templates and id conflicts are never installed.
Signatures a repository manages are read-only except for activation.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from sqlalchemy import select

from app.core.agents.context import in_agent_call
from app.core.clock import utc_now
from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.signatures.compiler import compile_signature
from app.core.signatures.repository import MAX_BYTES, BundleError, Bundle, parse_bundle, review
from app.models import Signature, SignatureSource
from app.models.template_repository import TemplateRepository
from app.schemas.signature import RepositoryCreate, RepositoryRead
from app.services.signature_history import keep
from app.services.signature_service import SignatureService, columns_from_definition


EVENT = 'template_repository.updated'

TIMEOUT = 20.0


def user_only(action: str) -> None:
    if in_agent_call():
        raise PermissionDeniedError(f'{action} is a decision for the user', details={'action': action})


def prefix(repository_id: int) -> str:
    return f'repo:{repository_id}/'


class TemplateRepositoryService(SignatureService):
    """
    Pinned template repositories and their reviewed updates.
    """

    def __init__(self, session: Any, bus: Any, transport: Optional[httpx.AsyncBaseTransport] = None):
        super().__init__(session, bus)
        self.transport = transport

    async def owned(self, repository_id: int) -> TemplateRepository:
        row = await self.session.get(TemplateRepository, repository_id)

        if row is None:
            raise NotFoundError('Template repository', repository_id)

        return row

    async def read(self, row: TemplateRepository) -> RepositoryRead:
        installed = await self.installed(row.id)

        return RepositoryRead(
            id=row.id, name=row.name, url=row.url, pinned_version=row.pinned_version, pinned_sha256=row.pinned_sha256,
            installed_at=row.installed_at, checked_at=row.checked_at, status=row.status, message=row.message,
            installed=len(installed),
            pending=None if not row.pending else {key: value for key, value in row.pending.items() if key != 'templates'},
        )

    async def list_repositories(self) -> List[RepositoryRead]:
        rows = (await self.session.execute(select(TemplateRepository).order_by(TemplateRepository.name))).scalars().all()

        return [await self.read(row) for row in rows]

    async def installed(self, repository_id: int) -> Dict[str, Signature]:
        rows = (await self.session.execute(select(Signature).where(Signature.source_path.like(f'{prefix(repository_id)}%')))).scalars().all()

        return {row.source_path[len(prefix(repository_id)):]: row for row in rows}

    async def fetch(self, url: str) -> bytes:
        """
        The bundle at `url`: HTTPS only, no redirects, bounded size.
        """

        async with httpx.AsyncClient(transport=self.transport, timeout=TIMEOUT, follow_redirects=False) as client:
            try:
                async with client.stream('GET', url, headers={'Accept': 'application/json'}) as response:
                    if response.status_code != 200:
                        raise InvalidValueError(f'The repository answered {response.status_code}', details={'url': url})

                    data = b''

                    async for chunk in response.aiter_bytes():
                        data += chunk

                        if len(data) > MAX_BYTES:
                            raise InvalidValueError('The bundle is larger than 5 MB', details={'url': url})

                    return data
            except httpx.HTTPError as error:
                raise InvalidValueError(f'The repository could not be reached: {error.__class__.__name__}', details={'url': url}) from error

    async def stage(self, row: TemplateRepository) -> None:
        """
        Fetch the bundle and keep it pending with its review, unless it is
        the pinned one.
        """

        try:
            bundle: Bundle = parse_bundle(await self.fetch(row.url))
        except (BundleError, InvalidValueError) as error:
            row.status, row.message, row.checked_at = 'failed', str(error)[:300], utc_now()
            await self.commit()
            raise InvalidValueError(str(error), details={'repository_id': row.id}) from error

        row.checked_at = utc_now()

        if bundle.sha256 == row.pinned_sha256:
            row.status, row.message, row.pending = 'current', None, None
            await self.commit()
            return

        installed = await self.installed(row.id)
        owners = {
            signature.signature_id: (signature.source_path[len(prefix(row.id)):] if (signature.source_path or '').startswith(prefix(row.id)) else '')
            for signature in (await self.session.execute(select(Signature))).scalars().all()
        }
        changes = review(bundle, {path: signature.template for path, signature in installed.items()}, owners)

        row.pending = {
            'version': bundle.version, 'sha256': bundle.sha256, 'fetched_at': row.checked_at.isoformat(),
            'review': changes.as_dict(), 'templates': bundle.templates,
        }
        row.status, row.message = 'review', None
        await self.commit()

    async def add(self, payload: RepositoryCreate) -> RepositoryRead:
        user_only('Adding a template repository')

        if urlparse(payload.url).scheme != 'https':
            raise InvalidValueError('A template repository is fetched over HTTPS only', details={'url': payload.url})

        if (await self.session.execute(select(TemplateRepository).where(TemplateRepository.name == payload.name))).scalar_one_or_none():
            raise ConflictError(f'A repository named "{payload.name}" already exists', details={'name': payload.name})

        row = TemplateRepository(name=payload.name, url=payload.url)
        self.session.add(row)
        await self.commit()
        await self.stage(row)

        if payload.sha256 and row.pending and row.pending['sha256'] != payload.sha256.lower():
            row.status, row.message = 'mismatch', 'The bundle does not match the SHA-256 you gave; nothing was installed'
            await self.commit()

        await self.announce(EVENT, {'action': 'added', 'id': row.id})

        return await self.read(row)

    async def check(self, repository_id: int) -> RepositoryRead:
        user_only('Checking a template repository')

        row = await self.owned(repository_id)
        await self.stage(row)
        await self.announce(EVENT, {'action': 'checked', 'id': row.id})

        return await self.read(row)

    async def pending_review(self, repository_id: int) -> Dict[str, Any]:
        row = await self.owned(repository_id)

        if not row.pending:
            raise ConflictError('Nothing is waiting for review', details={'repository_id': row.id})

        return {key: value for key, value in row.pending.items() if key != 'templates'}

    async def approve(self, repository_id: int, sha256: str) -> RepositoryRead:
        """
        Install the pending bundle, only if it is the digest reviewed.
        """

        user_only('Approving a template update')

        row = await self.owned(repository_id)
        pending = row.pending

        if not pending:
            raise ConflictError('Nothing is waiting for review', details={'repository_id': row.id})

        if pending['sha256'] != sha256.lower():
            raise ConflictError('The pending bundle changed; review it again', details={'pending': pending['sha256']})

        changes = pending['review']
        templates: Dict[str, str] = pending['templates']
        installed = await self.installed(row.id)

        for item in changes['added']:
            content = templates[item['path']]
            definition = compile_signature(content).definition
            self.session.add(Signature(**{
                **columns_from_definition(definition, definition.get('type') or 'custom'),
                'template': content, 'source': SignatureSource.USER, 'source_path': f'{prefix(row.id)}{item["path"]}',
                'is_active': True, 'signature_metadata': {**(definition.get('metadata') or {}), 'repository': row.id},
            }))

        for item in changes['changed']:
            signature = installed.get(item['path'])

            if signature is None:
                continue

            content = templates[item['path']]
            definition = compile_signature(content).definition
            await keep(self.session, signature, content)

            for key, value in columns_from_definition(definition, signature.category).items():
                setattr(signature, key, value)

            signature.template = content

        for item in changes['removed']:
            signature = installed.get(item['path'])

            if signature is not None:
                signature.is_active = False

        row.pinned_version, row.pinned_sha256, row.installed_at = pending['version'] or None, pending['sha256'], utc_now()
        row.pending, row.status, row.message = None, 'current', None
        await self.commit()
        await self.announce(EVENT, {'action': 'approved', 'id': row.id})
        await self.announce('signature.updated', {'repository': row.id})

        return await self.read(row)

    async def discard(self, repository_id: int) -> RepositoryRead:
        user_only('Discarding a template update')

        row = await self.owned(repository_id)
        row.pending, row.status = None, 'current' if row.pinned_sha256 else 'new'
        await self.commit()

        return await self.read(row)

    async def remove(self, repository_id: int) -> None:
        """
        Forget a repository; its signatures stay, deactivated and no
        longer managed.
        """

        user_only('Removing a template repository')

        row = await self.owned(repository_id)

        for path, signature in (await self.installed(row.id)).items():
            signature.is_active = False
            signature.source_path = None
            signature.signature_metadata = {key: value for key, value in (signature.signature_metadata or {}).items() if key != 'repository'}

        await self.session.delete(row)
        await self.commit()
        await self.announce(EVENT, {'action': 'removed', 'id': repository_id})
