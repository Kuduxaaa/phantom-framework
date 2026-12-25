"""
Attack drafts: create, read, change, delete, parse templates and
estimate.
"""

from typing import Any, Dict, List, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agents.context import current_principal
from app.core.events import EventBus
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.core.intruder import Quota, mark, parse_template, suggest
from app.core.intruder.limits import MAX_ATTACKS_PER_WORKSPACE
from app.core.redaction import in_agent_call
from app.models import Attack, AttackStatus
from app.repositories import AttackRepository
from app.runtime.intruder import IntruderRuntime
from app.schemas.intruder import AttackCreate, AttackRead, AttackSummary, AttackUpdate, EstimateRead, PositionsPreview, PositionsRequest
from app.services.base import BaseService
from app.services.intruder.compiler import AttackCompiler, config_of, estimate_read, plan_of
from app.services.intruder.flow_template import flow_template
from app.services.intruder.views import attack_read, attack_summary, positions_of
from app.services.payloads import current_actor
from app.services.proxy_service import ProxyService
from app.services.workspace_service import WorkspaceService


EVENT = 'attack.updated'

CONFIG_FIELDS = ('scheme', 'host', 'port', 'template', 'strategy', 'payload_sets', 'matchers', 'options')


def dumped(payload: Any, field: str) -> Any:
    """
    A configuration field of a request as stored JSON.
    """

    value = getattr(payload, field)

    if isinstance(value, list):
        return [item.model_dump(mode='json', exclude_none=True) for item in value]

    if hasattr(value, 'model_dump'):
        return value.model_dump(mode='json')

    return value


def default_name(text: str, host: str) -> str:
    """
    `METHOD host/path` from a clean request.
    """

    parts = text.split('\n', 1)[0].split(' ')
    method = parts[0] if parts and parts[0] else 'GET'
    path = parts[1].split('?', 1)[0] if len(parts) > 1 else '/'

    return f'{method} {host}{path}'[:255]


class AttackService(BaseService):
    """
    Attack drafts and their lookups.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, runtime: IntruderRuntime):
        super().__init__(session, bus)

        self.runtime = runtime
        self.attacks = AttackRepository(session)
        self.compiler = AttackCompiler(session, bus)
        self.workspace = WorkspaceService(session, bus)

    async def owned(self, attack_id: int) -> Attack:
        """
        An attack of a workspace.

        Raises:
            NotFoundError: It does not exist.
        """

        attack = await self.attacks.get(attack_id)

        if attack is None:
            raise NotFoundError('Attack', attack_id)

        return attack

    async def list(self, status: Optional[str] = None) -> List[AttackSummary]:
        """
        A workspace's attacks, newest first.
        """

        await self.workspace.get()

        return [attack_summary(attack, self.runtime.live(attack.id)) for attack in await self.attacks.for_workspace(status)]

    async def get(self, attack_id: int) -> AttackRead:
        """
        One attack with its configuration and live rate.
        """

        attack = await self.owned(attack_id)

        return attack_read(attack, self.runtime.live(attack.id))

    async def create(self, payload: AttackCreate) -> AttackRead:
        """
        Save a new draft.

        Raises:
            NotFoundError: The workspace, flow or a collection is not found.
            InvalidValueError: The configuration is incomplete or invalid,
                or the workspace holds too many attacks.
        """

        await self.workspace.get()

        if await self.attacks.count() >= MAX_ATTACKS_PER_WORKSPACE:
            raise InvalidValueError(f'A workspace may keep at most {MAX_ATTACKS_PER_WORKSPACE} attacks', details={'limit': MAX_ATTACKS_PER_WORKSPACE})

        config = {field: dumped(payload, field) for field in CONFIG_FIELDS}
        name = payload.name

        if payload.flow_id is not None:
            source = flow_template(await ProxyService(self.session, self.bus).owned(payload.flow_id), payload.auto_mark)
            config['template'] = config['template'] if config['template'] is not None else source.template
            config['scheme'] = config['scheme'] or source.scheme
            config['host'] = config['host'] or source.host
            config['port'] = config['port'] or source.port
            name = name or source.name

        missing = [field for field in ('scheme', 'host', 'port', 'template') if config[field] in (None, '')]

        if missing:
            raise InvalidValueError('Give a template with scheme, host and port, or a flow_id', details={'missing': missing})

        if payload.auto_mark and payload.flow_id is None and not plan_of(config).positions:
            text = parse_template(config['template']).text
            config['template'] = mark(text, [(item.start, item.end) for item in suggest(text)])

        compiled = await self.compiler.compile(config)

        principal = current_principal()

        attack = await self.attacks.add(Attack(
            name           = name or default_name(compiled.plan.template.text, compiled.plan.endpoint.host),
            status         = AttackStatus.DRAFT.value,
            actor          = current_actor().value,
            agent_id       = principal.agent_id if principal is not None and principal.is_agent else None,
            source_flow_id = payload.flow_id,
            positions      = positions_of(compiled.plan.template),
            total          = compiled.total,
            **{**config, 'host': str(config['host']).lower()},
        ))

        await self.commit()
        await self.changed('created', attack)

        return attack_read(attack)

    @staticmethod
    def own_name(config: Dict[str, Any]) -> Optional[str]:
        """
        The name a configuration gets by itself, or None when it is no
        longer acceptable.
        """

        try:
            plan = plan_of(config)

        except InvalidValueError:
            return None

        return default_name(plan.template.text, plan.endpoint.host)

    async def update(self, attack_id: int, payload: AttackUpdate) -> AttackRead:
        """
        Rename an attack, or change a draft's configuration.

        Raises:
            InvalidStateError: The configuration of a non-draft changes.
        """

        attack = await self.owned(attack_id)
        given = payload.model_fields_set
        changes: Dict[str, Any] = {}

        if 'name' in given and payload.name:
            changes['name'] = payload.name

        config_changes = {field: dumped(payload, field) for field in CONFIG_FIELDS if field in given and getattr(payload, field) is not None}

        if config_changes:
            if attack.status != AttackStatus.DRAFT.value:
                raise InvalidStateError('Only a draft attack can be reconfigured; create a new attack instead', details={'status': attack.status})

            config = {**config_of(attack), **config_changes}
            compiled = await self.compiler.compile(config)

            if 'name' not in changes and attack.name == self.own_name(config_of(attack)):
                changes['name'] = default_name(compiled.plan.template.text, compiled.plan.endpoint.host)

            changes.update(config)
            changes['host'] = str(config['host']).lower()
            changes['positions'] = positions_of(compiled.plan.template)
            changes['total'] = compiled.total

        if changes:
            attack = await self.attacks.update(attack, changes)
            await self.commit()
            await self.changed('updated', attack)

        return attack_read(attack, self.runtime.live(attack.id))

    async def delete(self, attack_id: int) -> None:
        """
        Delete an attack and its results; a running attack is stopped first.
        """

        attack = await self.owned(attack_id)

        await self.runtime.stop(attack.id)
        await self.attacks.delete(attack)
        await self.commit()

        await self.announce(EVENT, {'action': 'deleted', 'attack': {'id': attack_id}})

    async def positions(self, payload: PositionsRequest) -> PositionsPreview:
        """
        Parse a marked template and suggest positions.

        Raises:
            InvalidValueError: The template cannot be parsed.
        """

        await self.workspace.get()

        plan = plan_of({'template': payload.template})
        text = plan.template.text
        suggestions = suggest(text)

        return PositionsPreview(
            text        = text,
            positions   = positions_of(plan.template),
            suggestions = [{**item.__dict__, 'value': text[item.start:item.end]} for item in suggestions],
            auto        = mark(text, [(item.start, item.end) for item in suggestions]),
        )

    async def estimate(self, attack_id: int) -> EstimateRead:
        """
        What an attack would send, under the quota of the caller.
        """

        attack = await self.owned(attack_id)
        compiled = await self.compiler.compile(config_of(attack))

        return estimate_read(compiled, Quota.for_actor(in_agent_call()))

    async def changed(self, action: str, attack: Attack) -> None:
        """
        Announce a change to an attack (no configuration, no payloads).
        """

        data = {'action': action, 'attack': attack_summary(attack, self.runtime.live(attack.id)).model_dump(mode='json')}

        await self.announce(EVENT, data)

