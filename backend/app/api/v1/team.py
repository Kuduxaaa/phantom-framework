"""
The agents a conversation can call (`docs/agents/team.md`).
"""

from typing import List

from fastapi import APIRouter, status

from app.api.deps import Team
from app.schemas.team import TeamAgentCreate, TeamAgentRead, TeamAgentUpdate


router = APIRouter(tags=['team'])


@router.get('/team/agents', response_model=List[TeamAgentRead])
async def list_agents(team: Team) -> List[TeamAgentRead]:
    """
    The agents the user set up; Phantom starts with two.
    """

    return await team.agents()


@router.post('/team/agents', response_model=TeamAgentRead, status_code=status.HTTP_201_CREATED)
async def create_agent(payload: TeamAgentCreate, team: Team) -> TeamAgentRead:
    """
    Add an agent.
    """

    return await team.create_agent(payload)


@router.post('/team/agents/restore', response_model=List[TeamAgentRead])
async def restore_agents(team: Team) -> List[TeamAgentRead]:
    """
    Bring the starters back as they were.
    """

    return await team.restore()


@router.patch('/team/agents/{agent_id}', response_model=TeamAgentRead)
async def update_agent(agent_id: int, payload: TeamAgentUpdate, team: Team) -> TeamAgentRead:
    """
    Change an agent; a call that is going keeps the one it started with.
    """

    return await team.update_agent(agent_id, payload)


@router.delete('/team/agents/{agent_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_agent(agent_id: int, team: Team) -> None:
    """
    Remove an agent; conversations it worked in stay.
    """

    await team.remove_agent(agent_id)
