"""
Code sources (`docs/guides/findings.md`, "Source code"). User only:
adding, removing and checking one are decisions for the user, same as
checking an uploaded zip; a saved credential never leaves the backend.
"""

import json

from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional

from cryptography.fernet import InvalidToken, MultiFernet
from sqlalchemy import select

from app.config import Settings
from app.core.agents.context import in_agent_call
from app.core.config_key import config_fernet
from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.findings.formats.git_source import fetch_archive, fingerprint, transport
from app.models.code_source import CodeSource
from app.schemas.code_source import CodeSourceCreate, CodeSourceRead
from app.schemas.finding_transfer import FindingImportResult
from app.services.base import BaseService
from app.services.finding_transfer import FindingTransferService


def user_only(action: str) -> None:
    if in_agent_call():
        raise PermissionDeniedError(f'{action} is a decision for the user', details={'action': action})


@dataclass(frozen=True)
class Credential:
    kind:        Literal['basic', 'ssh']
    username:    Optional[str] = None
    token:       Optional[str] = None
    private_key: Optional[str] = None


class CodeSourceService(BaseService):
    """
    Add, list, remove and check Git repositories as a source of code.
    """

    def __init__(self, session, bus, settings: Settings):
        super().__init__(session, bus)

        self.settings = settings

    def fernet(self) -> MultiFernet:
        secret = self.settings.PHANTOM_CONFIG_KEY

        return config_fernet(secret.get_secret_value() if secret else None, self.settings.CONFIG_KEY_FILE)

    def encrypt(self, data: Dict[str, Any]) -> str:
        return self.fernet().encrypt(json.dumps(data).encode()).decode()

    def decrypt(self, row: CodeSource) -> Optional[Credential]:
        if not row.secrets:
            return None

        try:
            data: Dict[str, Any] = json.loads(self.fernet().decrypt(row.secrets.encode()).decode())
        except (InvalidToken, ValueError) as error:
            raise InvalidValueError('This source was encrypted with another configuration key; add its credential again', details={'source_id': row.id}) from error

        # A row saved before SSH sources existed has no "kind": it is always basic auth.
        return Credential(kind=data.get('kind', 'basic'), username=data.get('username'), token=data.get('token'), private_key=data.get('private_key'))

    def read(self, row: CodeSource) -> CodeSourceRead:
        # The transport already says which credential kind a secret can be,
        # so this never needs to decrypt one just to describe it.
        auth = ('basic' if transport(row.url) == 'https' else 'ssh') if row.secrets else None

        return CodeSourceRead(
            id=row.id, name=row.name, url=row.url, auth=auth,
            host_key_fingerprint=fingerprint(row.host_key) if row.host_key else None,
            created_at=row.created_at,
        )

    async def owned(self, source_id: int) -> CodeSource:
        row = await self.session.get(CodeSource, source_id)

        if row is None:
            raise NotFoundError('Code source', source_id)

        return row

    async def list_sources(self) -> List[CodeSourceRead]:
        rows = (await self.session.execute(select(CodeSource).order_by(CodeSource.name))).scalars().all()

        return [self.read(row) for row in rows]

    async def add(self, payload: CodeSourceCreate) -> CodeSourceRead:
        user_only('Adding a code source')
        kind = transport(payload.url)

        if (await self.session.execute(select(CodeSource).where(CodeSource.name == payload.name))).scalar_one_or_none():
            raise ConflictError(f'A code source named "{payload.name}" already exists', details={'name': payload.name})

        secrets = None

        if kind == 'https' and payload.username and payload.token:
            secrets = self.encrypt({'kind': 'basic', 'username': payload.username, 'token': payload.token})
        elif kind == 'ssh' and payload.private_key:
            secrets = self.encrypt({'kind': 'ssh', 'private_key': payload.private_key})

        row = CodeSource(name=payload.name, url=payload.url, secrets=secrets)
        self.session.add(row)
        await self.commit()
        await self.announce('code_source.updated', {'action': 'added', 'id': row.id})

        return self.read(row)

    async def remove(self, source_id: int) -> None:
        user_only('Removing a code source')

        row = await self.owned(source_id)
        await self.session.delete(row)
        await self.commit()
        await self.announce('code_source.updated', {'action': 'removed', 'id': source_id})

    async def check(self, source_id: int, ref: str, target_id: int, dry_run: bool) -> FindingImportResult:
        """
        Clone the repository at `ref` and check it like an uploaded zip.

        Raises:
            PermissionDeniedError: Inside an agent call.
            InvalidValueError: The repository or ref could not be read,
                or (SSH) the host's key no longer matches the one
                pinned the first time this source was checked.
        """

        user_only('Checking a code source')

        row = await self.owned(source_id)
        credential = self.decrypt(row)
        auth = (credential.username, credential.token) if credential and credential.kind == 'basic' and credential.username and credential.token else None
        ssh_key = credential.private_key if credential and credential.kind == 'ssh' else None

        data, new_host_key, commit = await fetch_archive(row.url, ref, auth, ssh_key, row.host_key)

        if new_host_key:
            row.host_key = new_host_key
            await self.commit()

        return await FindingTransferService(self.session, self.bus).source(data, target_id, dry_run, commit=commit)
