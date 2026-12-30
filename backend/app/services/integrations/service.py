"""
Managing the Slack and Linear connections (`docs/design/integrations.md`).
"""

import json

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.core.clock import utc_now
from app.core.events import EventBus
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError, ProviderFailedError
from app.core.integrations import linear, setup, slack
from app.models import AiProvider
from app.models.integration import Integration
from app.repositories.integration import IntegrationQuestionRepository, IntegrationRepository
from app.schemas.integration import (
    IntegrationKind,
    IntegrationPlace,
    IntegrationQuestionRead,
    IntegrationRead,
    IntegrationSetup,
    IntegrationTest,
    IntegrationUpdate,
    LinearConnect,
    SlackConnect,
)
from app.services.base import BaseService
from app.services.integrations.clients import LinearClient, SlackClient, problem
from app.services.webhooks.service import cipher


EVENT = 'integration.updated'

KINDS = ('slack', 'linear')


class NotConnectedError(InvalidStateError):
    """
    Raised when a service is used before the user connected it.
    """

    code = 'integration_not_connected'


def not_connected(kind: str) -> NotConnectedError:
    return NotConnectedError(f'{kind.capitalize()} is not connected', details={'kind': kind})


def secrets_of(row: Integration, settings: Settings) -> Dict[str, str]:
    """
    The tokens of a connection.

    Raises:
        ProviderFailedError: They were encrypted with a key Phantom no
            longer has.
    """

    try:
        return json.loads(cipher(settings).decrypt(row.secrets.encode('ascii')))

    except InvalidToken as error:
        raise ProviderFailedError('The stored tokens cannot be read with the current configuration key; enter them again', code='auth') from error


def waits_for(row: Integration) -> Optional[str]:
    """
    What keeps a connection from being listened to, None when nothing does.
    """

    if row.paused:
        return 'paused'

    if not row.places:
        return 'needs_places'

    return 'needs_model' if row.provider_id is None else None


def allows(row: Integration, place_id: str) -> bool:
    """
    Whether the user allowed a channel or team.
    """

    return any(place['id'] == place_id for place in row.places)


def link_base(value: Optional[str]) -> Optional[str]:
    """
    The address answers link to, checked.

    Raises:
        InvalidValueError: Not a plain http(s) address.
    """

    address = (value or '').strip().rstrip('/')

    if not address:
        return None

    parts = urlsplit(address)

    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.query or parts.fragment or any(char in address for char in '<>|()[] \t\n"`'):
        raise InvalidValueError('Enter the address people open Phantom at, e.g. https://phantom.example.com', details={'field': 'link_base_url'})

    return address


class IntegrationService(BaseService):
    """
    The connections of this workstation.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, settings: Settings, runtime: Any):
        super().__init__(session, bus)

        self.settings = settings
        self.runtime = runtime
        self.rows = IntegrationRepository(session)
        self.asked = IntegrationQuestionRepository(session)

    def slack(self) -> SlackClient:
        return SlackClient(self.runtime.endpoint('slack'))

    def linear(self) -> LinearClient:
        return LinearClient(self.runtime.endpoint('linear'))

    async def row(self, kind: str) -> Integration:
        """
        The connection to a service.

        Raises:
            NotConnectedError: There is none.
        """

        row = await self.rows.of(kind)

        if row is None:
            raise not_connected(kind)

        return row

    def read(self, kind: str, row: Optional[Integration], last: Any = None) -> IntegrationRead:
        if row is None:
            return IntegrationRead(kind=kind, state='not_connected', last_question_at=last)

        waits = waits_for(row)
        state, error, code = (waits, None, None) if waits else self.runtime.state(kind)

        return IntegrationRead(
            kind             = kind,
            state            = state,
            connected        = True,
            paused           = row.paused,
            account          = row.account,
            acts_as          = row.acts_as,
            token_hint       = row.token_hint,
            places           = row.places,
            default_place_id = row.default_place_id,
            provider_id      = row.provider_id,
            link_base_url    = row.link_base_url,
            error            = error,
            error_code       = code,
            connected_at     = row.connected_at,
            last_question_at = last,
        )

    async def list(self) -> List[IntegrationRead]:
        last = await self.asked.last()

        return [self.read(kind, await self.rows.of(kind), last.get(kind)) for kind in KINDS]

    async def changed(self, row: Integration) -> IntegrationRead:
        """
        Store a connection and let the listener take it up.
        """

        self.session.add(row)
        await self.commit()
        await self.session.refresh(row)
        self.runtime.refresh(row.kind)
        await self.announce(EVENT, {'kind': row.kind})

        return self.read(row.kind, row, (await self.asked.last()).get(row.kind))

    async def checked_provider(self, provider_id: Optional[int]) -> Optional[int]:
        if provider_id is not None and await self.session.get(AiProvider, provider_id) is None:
            raise NotFoundError('Provider', provider_id)

        return provider_id

    async def connect(self, kind: str, secrets: Dict[str, str], account_id: str, account: str, acts_as: str, is_app: bool, provider_id: Optional[int]) -> IntegrationRead:
        """
        Store checked tokens. Channels and teams are kept only while the
        workspace on the other side stays the same.
        """

        row = await self.rows.of(kind) or Integration(kind=kind, places=[], paused=False)

        if row.account_id != account_id:
            row.places = []
            row.default_place_id = None

        row.account_id = account_id
        row.account = account[:200]
        row.acts_as = acts_as[:200]
        row.is_app = is_app
        row.secrets = cipher(self.settings).encrypt(json.dumps(secrets).encode('utf-8')).decode('ascii')
        row.token_hint = next(iter(secrets.values()))[-4:]
        row.connected_at = utc_now()

        if provider_id is not None:
            row.provider_id = provider_id

        return await self.changed(row)

    @staticmethod
    def agreed(confirmed: bool) -> None:
        if not confirmed:
            raise InvalidValueError('Confirm that questions and answers may go to this service and to the chosen model', details={'field': 'confirm_sharing'})

    async def connect_slack(self, payload: SlackConnect) -> IntegrationRead:
        """
        Check both tokens with Slack and store them.
        """

        self.agreed(payload.confirm_sharing)

        bot, app = payload.bot_token.get_secret_value().strip(), payload.app_token.get_secret_value().strip()

        for field, token, prefix in (('bot_token', bot, 'xoxb-'), ('app_token', app, 'xapp-')):
            if not token.startswith(prefix):
                raise InvalidValueError(f'This token starts with {prefix}', details={'field': field})

        provider_id = await self.checked_provider(payload.provider_id)
        client = self.slack()
        who = await client.call('auth.test', bot)
        await client.socket_url(app)

        return await self.connect('slack', {'bot': bot, 'app': app}, str(who.get('team_id') or ''), str(who.get('team') or ''), str(who.get('user') or ''), True, provider_id)

    async def connect_linear(self, payload: LinearConnect) -> IntegrationRead:
        """
        Check the key with Linear and store it.
        """

        self.agreed(payload.confirm_sharing)

        key = payload.api_key.get_secret_value().strip()
        provider_id = await self.checked_provider(payload.provider_id)
        who = await self.linear().call(key, linear.WHOAMI)
        viewer, organization = linear.record(who.get('viewer')), linear.record(who.get('organization'))

        return await self.connect(
            'linear', {'key': key}, str(organization.get('id') or ''), str(organization.get('name') or ''), str(viewer.get('name') or ''), bool(viewer.get('app')), provider_id,
        )

    async def update(self, kind: IntegrationKind, payload: IntegrationUpdate) -> IntegrationRead:
        """
        Change what was sent; the rest stays.
        """

        row = await self.row(kind)
        sent = payload.model_fields_set

        if 'provider_id' in sent:
            row.provider_id = await self.checked_provider(payload.provider_id)

        if 'link_base_url' in sent:
            row.link_base_url = link_base(payload.link_base_url)

        if payload.paused is not None:
            row.paused = payload.paused

        if payload.place_ids is not None:
            row.places = await self.chosen(kind, payload.place_ids) if payload.place_ids else []

        if 'default_place_id' in sent:
            row.default_place_id = payload.default_place_id or None

            if row.default_place_id is not None and not allows(row, row.default_place_id):
                raise InvalidValueError('The default must be one of the allowed places', details={'field': 'default_place_id'})

        elif row.default_place_id is not None and not allows(row, row.default_place_id):
            row.default_place_id = None

        return await self.changed(row)

    async def chosen(self, kind: str, place_ids: List[str]) -> List[Dict[str, Any]]:
        """
        The channels or teams of these ids, as the service names them now.

        Raises:
            InvalidValueError: One of them does not exist there.
        """

        offered = {place.id: place for place in await self.places(kind)}
        unknown = [place_id for place_id in place_ids if place_id not in offered]

        if unknown:
            raise InvalidValueError(f'{kind.capitalize()} has no {unknown[0][:64]}, or does not show it to Phantom', details={'field': 'place_ids', 'unknown': unknown})

        return [offered[place_id].model_dump() for place_id in dict.fromkeys(place_ids)]

    async def disconnect(self, kind: IntegrationKind) -> None:
        """
        Forget the tokens and stop listening.
        """

        await self.session.delete(await self.row(kind))
        await self.commit()
        self.runtime.refresh(kind)
        await self.announce(EVENT, {'kind': kind})

    async def test(self, kind: IntegrationKind) -> IntegrationTest:
        """
        Ask the service who the stored credentials belong to.
        """

        row = await self.row(kind)

        try:
            secrets = secrets_of(row, self.settings)

            if kind == 'slack':
                client = self.slack()
                who = await client.call('auth.test', secrets['bot'])
                await client.socket_url(secrets['app'])
                account = who.get('team')

            else:
                account = linear.record((await self.linear().call(secrets['key'], linear.WHOAMI)).get('organization')).get('name')

        except ProviderFailedError as error:
            return IntegrationTest(ok=False, message=error.message, error_code=problem(error))

        return IntegrationTest(ok=True, message=f'Connected to {account}')

    async def places(self, kind: IntegrationKind) -> List[IntegrationPlace]:
        """
        What the service offers to choose from, by name.
        """

        secrets = secrets_of(await self.row(kind), self.settings)

        if kind == 'slack':
            found = [
                IntegrationPlace(id=str(item['id']), name=f'#{item.get("name") or item["id"]}'[:200], private=bool(item.get('is_private')), member=bool(item.get('is_member')))
                for item in await self.slack().channels(secrets['bot'])
            ]

        else:
            found = [
                IntegrationPlace(id=str(item['id']), name=f'{item.get("name")} ({item.get("key")})'[:200])
                for item in await self.linear().pages(secrets['key'], linear.TEAMS, 'teams') if item.get('id')
            ]

        return sorted(found, key=lambda place: place.name.lower())

    @staticmethod
    def setup(kind: IntegrationKind) -> IntegrationSetup:
        """
        What the user creates at a service before connecting it.
        """

        if kind == 'linear':
            return IntegrationSetup(kind=kind, create_url=setup.LINEAR_CREATE_URL, scopes=list(setup.LINEAR_SCOPES), priorities=linear.PRIORITIES)

        return IntegrationSetup(
            kind            = kind,
            create_url      = setup.SLACK_CREATE_URL,
            scopes          = list(setup.BOT_SCOPES),
            manifest        = setup.slack_manifest(),
            app_token_scope = setup.APP_TOKEN_SCOPE,
            command         = slack.COMMAND,
        )

    async def questions(self, kind: IntegrationKind, limit: int) -> List[IntegrationQuestionRead]:
        """
        What was asked, newest first.
        """

        return [
            IntegrationQuestionRead.model_validate(row, from_attributes=True)
            for row in await self.asked.recent(kind, limit)
        ]
