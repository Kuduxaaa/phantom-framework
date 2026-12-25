"""
The user's agents (`docs/agents/team.md`). Only the user creates, changes
or removes them.
"""

from typing import List

from sqlalchemy import select

from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.core.team.duties import STARTERS, accesses
from app.models import AiProvider, TeamAgent
from app.schemas.team import TeamAgentCreate, TeamAgentRead, TeamAgentUpdate
from app.services.agents import refuse_agents
from app.services.base import BaseService


MAX_AGENTS = 30


class TeamService(BaseService):
    """
    The agents a conversation can call.
    """

    async def agents(self) -> List[TeamAgentRead]:
        """
        The user's agents. With none, the starters are written.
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
        Remove an agent.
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
        Names are how agents are called, so they are unique; the
        access must fit the duty.
        """

        if any(other.id != row.id and other.name.lower() == row.name.lower() for other in others):
            raise InvalidValueError(f'Another agent is called {row.name}', details={'field': 'name'})

        if row.access not in accesses(row.duty):
            row.access = 'read'

        if row.provider_id is not None and await self.session.get(AiProvider, row.provider_id) is None:
            raise InvalidValueError('That model connection is gone', details={'field': 'provider_id'})
