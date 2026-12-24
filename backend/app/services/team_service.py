"""
The agent team's use cases (`docs/agents/team.md`): the agents the user
sets up, and the runs they work on. Everything here is the user's: an
agent never creates, changes or starts another one from outside a run.
"""

from typing import Any, List, Optional
from urllib.parse import urlsplit

from sqlalchemy import func, select

from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.core.findings.remediation import CLOSED
from app.core.team.duties import RESEARCHER, STARTERS, accesses
from app.models import Agent, AgentApproval, AgentMessage, AiProvider, AiUsage, Finding, TeamAgent, TeamClaim, TeamMessage, TeamRun, TeamStatus, TeamStep
from app.runtime.team import EVERYONE, TeamRuntime
from app.schemas.finding import FindingCreate
from app.schemas.target import TargetCreate
from app.schemas.team import TeamAgentCreate, TeamAgentRead, TeamAgentUpdate, TeamClaimRead, TeamFinding, TeamMessageRead, TeamRunCreate, TeamRunRead, TeamRunSummary, TeamSay, TeamStepRead
from app.services.agents import refuse_agents
from app.services.base import BaseService
from app.services.bridge.views import approval_read
from app.services.finding_requests import FindingRequestService
from app.services.finding_service import FindingService
from app.services.target_service import TargetService
from app.services.vault_service import VaultService


MAX_AGENTS = 30

MAX_RUNNING = 2


class TeamService(BaseService):
    """
    Agents and runs.
    """

    def __init__(self, session: Any, bus: Any, runtime: TeamRuntime):
        super().__init__(session, bus)

        self.runtime = runtime

    async def agents(self) -> List[TeamAgentRead]:
        """
        The user's agents. With none, the four starters are
        written: a team needs somebody.
        """

        refuse_agents('team.agents')

        rows = await self._agents()

        if not rows:
            self.session.add_all([TeamAgent(**starter, about='') for starter in STARTERS])
            await self.commit()
            rows = await self._agents()

        return [TeamAgentRead.model_validate(row) for row in rows]

    async def _agents(self) -> List[TeamAgent]:
        return list((await self.session.execute(select(TeamAgent).order_by(TeamAgent.id))).scalars())

    async def restore(self) -> List[TeamAgentRead]:
        """
        Bring back the starters that were removed, and give the ones that
        are there their first instructions again.
        """

        refuse_agents('team.agents')

        known = {row.key: row for row in await self._agents() if row.key}
        taken = {row.name.lower() for row in await self._agents() if row.key is None}

        for starter in STARTERS:
            row = known.get(starter['key'])
            values = {**starter, 'name': f'{starter["name"]} 2' if starter['name'].lower() in taken else starter['name'], 'enabled': True}

            if row is None:
                self.session.add(TeamAgent(**values, about=''))
            else:
                for name, value in values.items():
                    setattr(row, name, value)

        await self.commit()

        return await self.agents()

    async def create_agent(self, payload: TeamAgentCreate) -> TeamAgentRead:
        refuse_agents('team.agents')

        rows = await self._agents()

        if len(rows) >= MAX_AGENTS:
            raise InvalidStateError(f'At most {MAX_AGENTS} agents', details={'limit': MAX_AGENTS})

        row = TeamAgent(**payload.model_dump())
        await self._check(row, rows)
        self.session.add(row)
        await self.commit()
        await self.session.refresh(row)

        return TeamAgentRead.model_validate(row)

    async def update_agent(self, agent_id: int, payload: TeamAgentUpdate) -> TeamAgentRead:
        refuse_agents('team.agents')

        row = await self._agent(agent_id)

        with self.session.no_autoflush:
            for name in payload.model_fields_set:
                value = getattr(payload, name)

                if value is not None or name in ('provider_id', 'model'):
                    setattr(row, name, value)

            await self._check(row, await self._agents())

        await self.commit()
        await self.session.refresh(row)

        return TeamAgentRead.model_validate(row)

    async def remove_agent(self, agent_id: int) -> None:
        """
        Remove an agent; the runs it worked on keep its name.
        """

        refuse_agents('team.agents')

        await self.session.delete(await self._agent(agent_id))
        await self.commit()

    async def _agent(self, agent_id: int) -> TeamAgent:
        row = await self.session.get(TeamAgent, agent_id)

        if row is None:
            raise NotFoundError('Agent', agent_id)

        return row

    async def _check(self, row: TeamAgent, others: List[TeamAgent]) -> None:
        """
        Names are how agents address each other, so they are unique; the
        access must fit the duty.
        """

        if row.name.lower() == EVERYONE or any(other.id != row.id and other.name.lower() == row.name.lower() for other in others):
            raise InvalidValueError(f'Another agent is called {row.name}', details={'field': 'name'})

        if row.access not in accesses(row.duty):
            row.access = 'read'

        if row.provider_id is not None and await self.session.get(AiProvider, row.provider_id) is None:
            raise InvalidValueError('That model connection is gone', details={'field': 'provider_id'})

    async def _owned(self, vault_id: int, run_id: int) -> TeamRun:
        run = await self.session.get(TeamRun, run_id)

        if run is None or run.vault_id != vault_id:
            raise NotFoundError('Team run', run_id)

        return run

    async def runs(self, vault_id: int) -> List[TeamRunSummary]:
        """
        The vault's runs, newest first.
        """

        refuse_agents('team.runs')
        await self.ensure_vault(vault_id)

        rows = list((await self.session.execute(select(TeamRun).where(TeamRun.vault_id == vault_id).order_by(TeamRun.id.desc()).limit(100))).scalars())
        confirmed = dict((await self.session.execute(
            select(TeamClaim.run_id, func.count()).where(TeamClaim.run_id.in_([row.id for row in rows]), TeamClaim.state == 'confirmed').group_by(TeamClaim.run_id)
        )).all())

        return [self._summary(row, confirmed.get(row.id, 0)) for row in rows]

    @staticmethod
    def _summary(run: TeamRun, confirmed: int) -> TeamRunSummary:
        return TeamRunSummary(id=run.id, goal=run.goal, status=run.status, phase=run.phase, confirmed=confirmed, error=run.error, created_at=run.created_at, finished_at=run.finished_at)

    async def start(self, vault_id: int, payload: TeamRunCreate) -> TeamRunRead:
        """
        Give the team a goal.

        Raises:
            InvalidValueError: No model, or nobody who can research.
            InvalidStateError: Sharing was not confirmed, or enough runs
                are going.
        """

        refuse_agents('team.start')
        await VaultService(self.session, self.bus).get(vault_id)

        provider = await self.session.get(AiProvider, payload.provider_id)

        if provider is None or not provider.enabled:
            raise InvalidValueError('Choose a connected model', details={'field': 'provider_id'})

        if not (payload.model or provider.model):
            raise InvalidValueError('Choose a model', details={'field': 'model'})

        if not payload.confirm_sharing:
            raise InvalidStateError(f'What the agents read goes to {provider.display_name}; confirm that first', details={'reason': 'sharing_not_confirmed'})

        await self.agents()
        rows = [row for row in await self._agents() if (row.enabled if payload.agents is None else row.id in payload.agents)]

        if not any(row.duty == RESEARCHER for row in rows):
            raise InvalidValueError('The team needs at least one researcher', details={'field': 'agents'})

        going = (await self.session.execute(select(func.count()).select_from(TeamRun).where(TeamRun.status == TeamStatus.RUNNING.value))).scalar_one()

        if going >= MAX_RUNNING:
            raise InvalidStateError(f'At most {MAX_RUNNING} teams work at once; wait for one or stop it', details={'limit': MAX_RUNNING})

        run = TeamRun(
            vault_id=vault_id, goal=payload.goal, status=TeamStatus.RUNNING.value, phase='plan', agents=[row.id for row in rows], provider_id=provider.id,
            model=payload.model or provider.model, token_limit=payload.token_limit or 0, unattended=payload.unattended,
        )
        self.session.add(run)
        await self.commit()
        await self.session.refresh(run)
        self.runtime.launch(run.id)
        await self.runtime.announce(run.id)

        return await self.get(vault_id, run.id)

    async def get(self, vault_id: int, run_id: int) -> TeamRunRead:
        """
        A run with its steps, claims, messages and open questions.
        """

        refuse_agents('team.runs')

        run = await self._owned(vault_id, run_id)
        steps = await self._rows(TeamStep, run_id)
        claims = await self._rows(TeamClaim, run_id)
        talks = [step.conversation_id for step in steps if step.conversation_id is not None]
        tokens = dict((await self.session.execute(
            select(AiUsage.conversation_id, func.sum(AiUsage.input_tokens + AiUsage.output_tokens)).where(AiUsage.conversation_id.in_(talks)).group_by(AiUsage.conversation_id)
        )).all())
        calls = dict((await self.session.execute(
            select(AgentMessage.conversation_id, func.count()).where(AgentMessage.conversation_id.in_(talks), AgentMessage.type == 'tool_call').group_by(AgentMessage.conversation_id)
        )).all())
        latest = select(func.max(AgentMessage.id)).where(AgentMessage.conversation_id.in_(talks), AgentMessage.type == 'tool_call').group_by(AgentMessage.conversation_id)
        doing = dict((await self.session.execute(select(AgentMessage.conversation_id, AgentMessage.content).where(AgentMessage.id.in_(latest)))).all())
        approvals = list((await self.session.execute(select(AgentApproval).where(AgentApproval.conversation_id.in_(talks), AgentApproval.state == 'pending').order_by(AgentApproval.id))).scalars())
        public = dict((await self.session.execute(select(Agent.id, Agent.public_id).where(Agent.id.in_([row.requested_by_agent_id for row in approvals])))).all())

        return TeamRunRead(
            **self._summary(run, sum(claim.state == 'confirmed' for claim in claims)).model_dump(),
            agents=run.agents, unattended=run.unattended, token_limit=run.token_limit or None, tokens=sum(int(value or 0) for value in tokens.values()), report=run.report,
            steps=[TeamStepRead.model_validate(step).model_copy(update={
                'tokens': int(tokens.get(step.conversation_id) or 0),
                'calls':  calls.get(step.conversation_id, 0),
                'doing':  doing.get(step.conversation_id, '').split(' ')[0] or None if step.status == TeamStatus.RUNNING.value else None,
            }) for step in steps],
            claims=[TeamClaimRead.model_validate(claim) for claim in claims],
            messages=[TeamMessageRead.model_validate(row) for row in await self._rows(TeamMessage, run_id)],
            approvals=[approval_read(row, public) for row in approvals],
        )

    async def _rows(self, model: Any, run_id: int) -> List[Any]:
        return list((await self.session.execute(select(model).where(model.run_id == run_id).order_by(model.id))).scalars())

    async def stop(self, vault_id: int, run_id: int) -> TeamRunRead:
        refuse_agents('team.stop')
        run = await self._owned(vault_id, run_id)
        await self.runtime.stop(run_id)
        await self.session.refresh(run)

        return await self.get(vault_id, run_id)

    async def remove(self, vault_id: int, run_id: int) -> None:
        """
        Delete a run with its claims and messages; the audit and the
        findings recorded from it stay.
        """

        refuse_agents('team.remove')
        run = await self._owned(vault_id, run_id)
        await self.runtime.stop(run_id)
        await self.session.delete(run)
        await self.commit()
        await self.announce('team.updated', {'action': 'deleted', 'id': run_id}, vault_id)

    async def say(self, vault_id: int, run_id: int, payload: TeamSay) -> TeamRunRead:
        """
        Tell the team something while it works; whoever it is for reads
        it before their next step.
        """

        refuse_agents('team.say')
        run = await self._owned(vault_id, run_id)

        if run.status != TeamStatus.RUNNING.value:
            raise InvalidStateError('The team is done; start a new goal')

        names = {row.name.lower(): row.name for row in await self._agents() if row.id in run.agents}
        recipient = EVERYONE if payload.to.lower() == EVERYONE else names.get(payload.to.lower())

        if recipient is None:
            raise InvalidValueError(f'{payload.to} is not in this team', details={'field': 'to'})

        self.session.add(TeamMessage(run_id=run_id, step_id=None, sender='You', recipient=recipient, text=payload.text))
        await self.commit()
        await self.runtime.announce(run_id)

        return await self.get(vault_id, run_id)

    async def record(self, vault_id: int, run_id: int, claim_id: int) -> TeamFinding:
        """
        Record a claim as a finding with its requests, or return the one
        recorded before.
        """

        refuse_agents('team.record')
        await self._owned(vault_id, run_id)
        claim = await self.session.get(TeamClaim, claim_id)

        if claim is None or claim.run_id != run_id:
            raise NotFoundError('Claim', claim_id)

        known = await self.session.get(Finding, claim.finding_id) if claim.finding_id else None

        if known is not None and known.status not in CLOSED:
            return TeamFinding(finding_id=known.id)

        flows = list(dict.fromkeys(item['id'] for item in [*claim.verdict_evidence, *claim.evidence] if item['kind'] == 'flow'))[:20]
        links = FindingRequestService(self.session, self.bus)
        url = claim.url or (next(iter([(await links.flow(vault_id, flow_id)).url for flow_id in flows[:1]]), None))
        created = await FindingService(self.session, self.bus).create(vault_id, FindingCreate(
            target_id=await self._target(vault_id, url), title=claim.title, severity=claim.severity, affected_url=url, description=claim.detail, poc=claim.steps,
            severity_rationale=claim.reason, confidence='certain' if claim.state == 'confirmed' else 'tentative',
        ))
        finding_id = created.id

        for flow_id in flows:
            await links.link(vault_id, finding_id, flow_id, None)

        claim = await self.session.get(TeamClaim, claim_id)
        claim.finding_id = finding_id
        await self.commit()
        await self.runtime.announce(run_id)

        return TeamFinding(finding_id=finding_id)

    async def _target(self, vault_id: int, url: Optional[str]) -> int:
        targets = TargetService(self.session, self.bus)
        host = urlsplit(url or '').hostname

        if host:
            known = await targets.targets.find_by_identifier(vault_id, host)

            return known.id if known is not None else (await targets.create(vault_id, TargetCreate(identifier=host))).id

        first = next(iter(await targets.list(vault_id)), None)

        if first is None:
            raise InvalidValueError('The claim names no address; add a target first', details={'field': 'url'})

        return first.id
