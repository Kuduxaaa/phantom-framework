"""
Agents that work together (`docs/agents/team.md`).
"""

from typing import List

from fastapi import APIRouter, status

from app.api.deps import Team
from app.schemas.team import TeamAgentCreate, TeamAgentRead, TeamAgentUpdate, TeamFinding, TeamRunCreate, TeamRunRead, TeamRunSummary, TeamSay


router = APIRouter(tags=['team'])


@router.get('/team/agents', response_model=List[TeamAgentRead])
async def list_agents(team: Team) -> List[TeamAgentRead]:
    """
    The agents the user set up; Phantom starts with four.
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
    Bring the four starters back as they were.
    """

    return await team.restore()


@router.patch('/team/agents/{agent_id}', response_model=TeamAgentRead)
async def update_agent(agent_id: int, payload: TeamAgentUpdate, team: Team) -> TeamAgentRead:
    """
    Change an agent; runs that are going keep the one they started with.
    """

    return await team.update_agent(agent_id, payload)


@router.delete('/team/agents/{agent_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_agent(agent_id: int, team: Team) -> None:
    """
    Remove an agent; past runs keep its name.
    """

    await team.remove_agent(agent_id)


@router.get('/team/runs', response_model=List[TeamRunSummary])
async def list_runs(team: Team) -> List[TeamRunSummary]:
    """
    What the team worked on in the workspace, newest first.
    """

    return await team.runs()


@router.post('/team/runs', response_model=TeamRunRead, status_code=status.HTTP_201_CREATED)
async def start_run(payload: TeamRunCreate, team: Team) -> TeamRunRead:
    """
    Give the team a goal.
    """

    return await team.start(payload)


@router.get('/team/runs/{run_id}', response_model=TeamRunRead)
async def get_run(run_id: int, team: Team) -> TeamRunRead:
    """
    A run with its steps, claims, messages and open approvals.
    """

    return await team.get(run_id)


@router.post('/team/runs/{run_id}/stop', response_model=TeamRunRead)
async def stop_run(run_id: int, team: Team) -> TeamRunRead:
    """
    Stop the team; what it found stays.
    """

    return await team.stop(run_id)


@router.post('/team/runs/{run_id}/messages', response_model=TeamRunRead)
async def say(run_id: int, payload: TeamSay, team: Team) -> TeamRunRead:
    """
    Tell one agent, or everyone, something while they work.
    """

    return await team.say(run_id, payload)


@router.post('/team/runs/{run_id}/claims/{claim_id}/finding', response_model=TeamFinding, status_code=status.HTTP_201_CREATED)
async def record_claim(run_id: int, claim_id: int, team: Team) -> TeamFinding:
    """
    Record a claim as a finding with its requests.
    """

    return await team.record(run_id, claim_id)


@router.delete('/team/runs/{run_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_run(run_id: int, team: Team) -> None:
    """
    Delete a run; findings recorded from it stay.
    """

    await team.remove(run_id)
