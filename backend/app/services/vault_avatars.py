"""
Vault pictures (`docs/guides/vaults.md`, "Appearance").

A picture is a PNG, JPEG, WebP or GIF of at most `MAX_BYTES`, recognised
from its bytes, not from what the sender claims. It is set by the user,
either uploaded or taken from the program linked to the vault: Phantom
then downloads the program's picture once over HTTPS (following at most
`MAX_REDIRECTS` redirects, never to plain HTTP) and serves it from here,
so the interface never loads anything from the platform. The vault's
`avatar_version` changes with each picture so the interface reloads it.
"""

import base64
import binascii

from datetime import datetime, timezone
from typing import Optional, Tuple

import httpx

from sqlalchemy import select

from app.core.exceptions import InvalidValueError, NotFoundError
from app.models import Vault
from app.models.bounty import BountyProgram
from app.models.vault_avatar import VaultAvatar
from app.schemas.vault import VaultRead
from app.services.base import BaseService
from app.services.bounty_access import user_only
from app.services.pictures import MAX_BYTES, checked, download, image_type, program_picture
from app.services.vault_service import VaultService


__all__ = ['MAX_BYTES', 'VaultAvatarService', 'checked', 'decode', 'download', 'image_type', 'program_picture']


def decode(text: str) -> bytes:
    payload = text.split(',', 1)[1] if text.startswith('data:') else text

    try:
        return base64.b64decode(payload, validate=True)

    except (binascii.Error, ValueError):
        raise InvalidValueError('The picture is not valid base64') from None


class VaultAvatarService(BaseService):
    """
    Set, read and remove a vault's picture.
    """

    async def vault(self, vault_id: int) -> Vault:
        vault = await self.session.get(Vault, vault_id)

        if vault is None:
            raise NotFoundError('Workspace', vault_id)

        return vault

    async def read(self, vault_id: int) -> Tuple[bytes, str]:
        """
        Raises:
            NotFoundError: The vault has no picture.
        """

        row = await self.session.get(VaultAvatar, vault_id)

        if row is None:
            raise NotFoundError('Workspace picture', vault_id)

        return row.data, row.mime

    async def saved(self, vault: Vault) -> VaultRead:
        await self.commit()
        await self.session.refresh(vault)
        result = await VaultService(self.session, self.bus).read(vault)
        await self.announce('vault.updated', result.model_dump(mode='json'))

        return result

    async def store(self, vault_id: int, data: bytes, source: str) -> VaultRead:
        vault = await self.vault(vault_id)
        mime = checked(data)
        row = await self.session.get(VaultAvatar, vault_id)
        moment = datetime.now(timezone.utc)

        if row is None:
            self.session.add(VaultAvatar(vault_id=vault_id, data=data, mime=mime, source=source, updated_at=moment))
        else:
            row.data, row.mime, row.source, row.updated_at = data, mime, source, moment

        vault.avatar_version = (vault.avatar_version or 0) + 1

        return await self.saved(vault)

    async def upload(self, vault_id: int, encoded: str) -> VaultRead:
        """
        Set an uploaded picture (user only).
        """

        user_only('Changing a workspace picture')

        return await self.store(vault_id, decode(encoded), 'upload')

    async def from_program(self, vault_id: int, transport: Optional[httpx.AsyncBaseTransport] = None) -> VaultRead:
        """
        Take the picture of the program linked to the vault (user only).

        Raises:
            NotFoundError: No linked program, or it has no picture.
        """

        user_only('Changing a workspace picture')
        await self.vault(vault_id)

        programs = (await self.session.execute(select(BountyProgram).where(BountyProgram.vault_id == vault_id))).scalars()
        url = next((found for found in (program_picture(program) for program in programs) if found), None)

        if url is None:
            raise NotFoundError('Picture of a program linked to this workspace', vault_id)

        return await self.store(vault_id, await download(url, transport), 'program')

    async def remove(self, vault_id: int) -> VaultRead:
        user_only('Changing a workspace picture')
        vault = await self.vault(vault_id)
        row = await self.session.get(VaultAvatar, vault_id)

        if row is not None:
            await self.session.delete(row)

        vault.avatar_version = None

        return await self.saved(vault)

