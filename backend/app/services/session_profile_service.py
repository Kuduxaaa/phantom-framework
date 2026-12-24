"""
Session profiles of a vault (`docs/guides/session-profiles.md`).

The user provides test identities: headers and a scoped cookie jar,
encrypted with the configuration key. Only the user creates, changes or
deletes them, since they are the user's credentials; agents with
`workspace.read` see their names, roles and health, never values or
hints, and use them only through the Repeater tab a user assigned. A
health check sends the profile's check request through the replay tool
(scope, engagement rules, emergency stop, recorded in history) and marks
the profile healthy, expired (401 or 403) or failing.
"""

import json

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken, MultiFernet
from sqlalchemy import func, select

from app.config import Settings
from app.core.agents.context import in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.config_key import config_fernet
from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.sessions.profile import JarCookie, ProfileValues, apply_profile
from app.models.session_profile import SessionProfile
from app.schemas.proxy import ReplayRequest
from app.schemas.session_profiles import (
    CookieInput, CookieRead, HeaderInput, HeaderRead, ProfileCheck, SessionProfileCreate, SessionProfileRead, SessionProfileUpdate,
)
from app.services.base import BaseService
from app.services.proxy_service import ProxyService
from app.services.vault_service import VaultService


EVENT = 'session_profile.updated'

MAX_PROFILES = 50

EXPIRED_STATUSES = frozenset({401, 403})


def hint(value: str) -> str:
    return value[-4:] if len(value) >= 8 else ''


def health_of(status: Optional[int], error: Optional[str], body: str, check: ProfileCheck) -> tuple:
    """
    (health, note) for a check's answer.
    """

    if error:
        return 'failing', f'The check request failed: {error}'[:500]

    if status in EXPIRED_STATUSES and check.expect_status not in EXPIRED_STATUSES:
        return 'expired', f'The check answered {status}: sign in again and update the profile'

    if check.expect_status is not None and status != check.expect_status:
        return 'failing', f'The check answered {status}, expected {check.expect_status}'

    if check.expect_text and check.expect_text not in body:
        return 'failing', f'The check answer does not contain "{check.expect_text}"'[:500]

    return 'healthy', f'The check answered {status}'


class SessionProfileService(BaseService):
    """
    Create, read, check and apply session profiles.
    """

    def __init__(self, session, bus, settings: Settings):
        super().__init__(session, bus)

        self.settings = settings
        self.vaults = VaultService(session, bus)

    def fernet(self) -> MultiFernet:
        secret = self.settings.PHANTOM_CONFIG_KEY

        return config_fernet(secret.get_secret_value() if secret else None, self.settings.CONFIG_KEY_FILE)

    def decrypt(self, row: SessionProfile) -> Dict[str, Any]:
        try:
            return json.loads(self.fernet().decrypt(row.secrets.encode()).decode())

        except (InvalidToken, ValueError) as error:
            raise InvalidValueError('This profile was encrypted with another configuration key; enter its values again', details={'profile_id': row.id}) from error

    def encrypt(self, data: Dict[str, Any]) -> str:
        return self.fernet().encrypt(json.dumps(data).encode()).decode()

    @staticmethod
    def refuse_agents(action: str) -> None:
        if in_agent_call():
            raise PermissionDeniedError(f'Session profiles hold the user\'s credentials; only the user can {action} them')

    async def owned(self, vault_id: int, profile_id: int) -> SessionProfile:
        row = await self.session.get(SessionProfile, profile_id)

        if row is None or row.vault_id != vault_id:
            raise NotFoundError('Session profile', profile_id)

        return row

    def read(self, row: SessionProfile) -> SessionProfileRead:
        data = self.decrypt(row)
        agent = in_agent_call()

        return SessionProfileRead(
            id                = row.id,
            vault_id          = row.vault_id,
            name              = row.name,
            role              = row.role,
            description       = row.description,
            headers           = [HeaderRead(name=name, hint='' if agent else hint(value)) for name, value in data.get('headers', [])],
            cookies           = [CookieRead(name=item['name'], domain=item['domain'], path=item['path'], host_only=item['host_only'], hint='' if agent else hint(item['value'])) for item in data.get('cookies', [])],
            check             = ProfileCheck(**row.check) if row.check else None,
            health            = row.health,
            health_note       = row.health_note,
            health_checked_at = row.health_checked_at,
            has_login         = bool(row.login),
            created_at        = row.created_at,
            updated_at        = row.updated_at,
        )

    @staticmethod
    def merge_headers(given: List[HeaderInput], stored: List[List[str]]) -> List[List[str]]:
        old = {name.lower(): value for name, value in stored}
        merged: List[List[str]] = []

        for header in given:
            value = header.value if header.value is not None else old.get(header.name.lower())

            if value is None:
                raise InvalidValueError(f'Header {header.name} needs a value', details={'field': 'headers', 'name': header.name})

            merged.append([header.name, value])

        return merged

    @staticmethod
    def merge_cookies(given: List[CookieInput], stored: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        old = {(item['name'], item['domain'].lower(), item['path']): item['value'] for item in stored}
        merged: List[Dict[str, Any]] = []

        for cookie in given:
            value = cookie.value if cookie.value is not None else old.get((cookie.name, cookie.domain.lower(), cookie.path))

            if value is None:
                raise InvalidValueError(f'Cookie {cookie.name} needs a value', details={'field': 'cookies', 'name': cookie.name})

            merged.append({'name': cookie.name, 'value': value, 'domain': cookie.domain.lower(), 'path': cookie.path, 'host_only': cookie.host_only})

        return merged

    async def changed(self, vault_id: int, profile_id: int, action: str) -> None:
        await self.announce(EVENT, {'profile_id': profile_id, 'action': action}, vault_id=vault_id)

    async def list(self, vault_id: int) -> List[SessionProfileRead]:
        require(Resource.WORKSPACE, Action.READ, vault_id)

        await self.vaults.get(vault_id)
        rows = (await self.session.execute(select(SessionProfile).where(SessionProfile.vault_id == vault_id).order_by(func.lower(SessionProfile.name)))).scalars().all()

        return [self.read(row) for row in rows]

    async def get(self, vault_id: int, profile_id: int) -> SessionProfileRead:
        require(Resource.WORKSPACE, Action.READ, vault_id)

        return self.read(await self.owned(vault_id, profile_id))

    async def name_taken(self, vault_id: int, name: str, exclude: Optional[int] = None) -> bool:
        query = select(func.count()).select_from(SessionProfile).where(SessionProfile.vault_id == vault_id, func.lower(SessionProfile.name) == name.lower())

        if exclude is not None:
            query = query.where(SessionProfile.id != exclude)

        return bool((await self.session.execute(query)).scalar_one())

    async def create(self, vault_id: int, payload: SessionProfileCreate) -> SessionProfileRead:
        self.refuse_agents('create')

        await self.vaults.get(vault_id)
        count = (await self.session.execute(select(func.count()).select_from(SessionProfile).where(SessionProfile.vault_id == vault_id))).scalar_one()

        if count >= MAX_PROFILES:
            raise InvalidValueError(f'A workspace holds at most {MAX_PROFILES} session profiles', details={'limit': MAX_PROFILES})

        if await self.name_taken(vault_id, payload.name):
            raise ConflictError(f'A session profile named {payload.name} already exists in this workspace', details={'field': 'name'})

        secrets = {'headers': self.merge_headers(payload.headers, []), 'cookies': self.merge_cookies(payload.cookies, [])}
        row = SessionProfile(
            vault_id    = vault_id,
            name        = payload.name,
            role        = payload.role or None,
            description = payload.description,
            secrets     = self.encrypt(secrets),
            check       = payload.check.model_dump() if payload.check else None,
        )

        self.session.add(row)
        await self.session.flush()
        await self.commit()
        await self.session.refresh(row)
        await self.changed(vault_id, row.id, 'created')

        return self.read(row)

    async def update(self, vault_id: int, profile_id: int, payload: SessionProfileUpdate) -> SessionProfileRead:
        self.refuse_agents('change')

        row = await self.owned(vault_id, profile_id)
        fields = payload.model_fields_set

        if 'name' in fields and payload.name:
            if await self.name_taken(vault_id, payload.name, exclude=row.id):
                raise ConflictError(f'A session profile named {payload.name} already exists in this workspace', details={'field': 'name'})

            row.name = payload.name

        if 'role' in fields:
            row.role = payload.role or None

        if 'description' in fields:
            row.description = payload.description

        if 'check' in fields:
            row.check = payload.check.model_dump() if payload.check else None

        if 'headers' in fields or 'cookies' in fields:
            stored = self.decrypt(row)

            if payload.headers is not None:
                stored['headers'] = self.merge_headers(payload.headers, stored.get('headers', []))

            if payload.cookies is not None:
                stored['cookies'] = self.merge_cookies(payload.cookies, stored.get('cookies', []))

            row.secrets = self.encrypt(stored)
            row.health, row.health_note = 'unknown', 'Values changed since the last check'

        await self.commit()
        await self.session.refresh(row)
        await self.changed(vault_id, row.id, 'updated')

        return self.read(row)

    async def remove(self, vault_id: int, profile_id: int) -> None:
        self.refuse_agents('delete')

        row = await self.owned(vault_id, profile_id)

        await self.session.delete(row)
        await self.commit()
        await self.changed(vault_id, profile_id, 'deleted')

    async def owned_all(self, vault_id: int) -> List[SessionProfile]:
        """
        Every stored profile of a vault (rows, not reads), by name.
        """

        return list((await self.session.execute(select(SessionProfile).where(SessionProfile.vault_id == vault_id).order_by(func.lower(SessionProfile.name)))).scalars().all())

    async def values(self, vault_id: int, profile_id: int) -> ProfileValues:
        """
        The decrypted values to apply to a send; never returned by the API.
        """

        data = self.decrypt(await self.owned(vault_id, profile_id))

        return ProfileValues(
            headers = tuple((name, value) for name, value in data.get('headers', [])),
            cookies = tuple(JarCookie(**item) for item in data.get('cookies', [])),
        )

    async def mark(self, vault_id: int, profile_id: int, health: str, note: str) -> None:
        """
        Record a profile's health (a check, or an authentication failure a
        Repeater send met).
        """

        row = await self.session.get(SessionProfile, profile_id)

        if row is None or row.vault_id != vault_id:
            return

        row.health, row.health_note, row.health_checked_at = health, note[:500], datetime.now(timezone.utc)
        await self.commit()
        await self.session.refresh(row)
        await self.changed(vault_id, profile_id, 'health')

    async def check(self, vault_id: int, profile_id: int) -> SessionProfileRead:
        """
        Send the profile's check request and record its health.

        Raises:
            InvalidValueError: The profile has no check request.
            ScopeViolationError: The check URL is out of scope.
        """

        require(Resource.TESTING, Action.EXECUTE, vault_id)

        row = await self.owned(vault_id, profile_id)

        if not row.check:
            raise InvalidValueError('Set a check request on this profile first', details={'field': 'check'})

        check = ProfileCheck(**row.check)
        parts = urlsplit(check.url)
        headers = apply_profile([], parts.hostname or '', parts.path or '/', await self.values(vault_id, profile_id))
        flow = await ProxyService(self.session, self.bus).replay(vault_id, ReplayRequest(method=check.method, url=check.url, headers=headers))

        body = flow.response_body.content if flow.response_body is not None and flow.response_body.encoding != 'base64' else ''
        health, note = health_of(flow.status_code, flow.error, body or '', check)

        await self.mark(vault_id, profile_id, health, note)

        return self.read(await self.owned(vault_id, profile_id))
