"""
Validation and bookkeeping shared by the token use cases: live tokens,
grants from a preset, permitted vaults, expiry, and the user's audit rows.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional, Set

from app.core.agents.permissions import GrantSet
from app.core.agents.presets import DEFAULT_PRESET, preset
from app.core.exceptions import InvalidStateError, InvalidValueError
from app.models import AgentAudit, AgentToken
from app.repositories import VaultRepository
from app.services.agents.access import AgentAccess
from app.services.agents.status import aware, token_status, utc_now


class TokenChecks(AgentAccess):
    """
    Checks of the token use cases.
    """

    async def live(self, token_id: int) -> AgentToken:
        """
        A token that is not revoked.

        Raises:
            InvalidStateError: It is revoked.
        """

        token = await self.token(token_id)

        if token_status(token, utc_now()) == 'revoked':
            raise InvalidStateError('A revoked token cannot change; create a new one', details={'token_id': token_id})

        return token

    @staticmethod
    def grants_of(raw: Optional[Dict[str, List[str]]], preset_key: Optional[str]) -> GrantSet:
        """
        The grants of a new token: explicit grants, else the preset's.

        Raises:
            InvalidValueError: Unknown preset or grant.
        """

        if raw is not None:
            return GrantSet.parse(raw)

        try:
            return preset(preset_key or DEFAULT_PRESET).grants

        except KeyError:
            raise InvalidValueError(f'Unknown preset {preset_key}', details={'field': 'preset'}) from None

    async def checked_vaults(self, all_vaults: bool, vault_ids: List[int]) -> Set[int]:
        """
        The permitted vault ids, all of which must exist.

        Raises:
            InvalidValueError: No vault while not all vaults, or an
                unknown vault.
        """

        if all_vaults:
            return set()

        if not vault_ids:
            raise InvalidValueError('Choose at least one workspace, or all workspaces', details={'field': 'vault_ids'})

        repository = VaultRepository(self.session)

        for vault_id in set(vault_ids):
            if await repository.get(vault_id) is None:
                raise InvalidValueError(f'Workspace {vault_id} does not exist', details={'field': 'vault_ids', 'vault_id': vault_id})

        return set(vault_ids)

    @staticmethod
    def checked_expiry(value: Optional[datetime]) -> Optional[datetime]:
        """
        An expiry that lies in the future (None: never expires).

        Raises:
            InvalidValueError: It is in the past.
        """

        expires = aware(value)

        if expires is not None and expires <= utc_now():
            raise InvalidValueError('The expiry must be in the future', details={'field': 'expires_at'})

        return expires

    async def audit_user(self, operation: str, token_id: int, refs: Optional[Dict[str, Any]] = None) -> None:
        """
        Record a user's management operation in this unit of work.
        """

        await self.audit_rows.add(AgentAudit(
            actor       = 'user',
            token_id    = token_id,
            transport   = 'rest',
            operation   = operation,
            outcome     = 'ok',
            object_refs = {'token_id': token_id, **(refs or {})},
        ))
