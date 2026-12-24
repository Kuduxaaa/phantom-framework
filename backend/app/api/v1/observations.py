"""
What recorded traffic shows (`docs/guides/observations.md`).
"""

from fastapi import APIRouter, status

from app.api.deps import Observations
from app.schemas.observation import ObservationFinding, ObservationPick, ObservationsRead, TokenCheck, TokenChecks


router = APIRouter(prefix='/vaults/{vault_id}', tags=['observations'])


@router.get('/observations', response_model=ObservationsRead)
async def list_observations(vault_id: int, observations: Observations) -> ObservationsRead:
    """
    What the newest recorded requests in scope show; nothing is sent.
    """

    return await observations.list(vault_id)


@router.post('/observations/finding', response_model=ObservationFinding, status_code=status.HTTP_201_CREATED)
async def record_observation(vault_id: int, payload: ObservationPick, observations: Observations) -> ObservationFinding:
    """
    Record an observation as a finding with its requests.
    """

    return await observations.record(vault_id, payload)


@router.post('/observations/tokens', response_model=TokenChecks)
async def check_tokens(vault_id: int, payload: TokenCheck, observations: Observations) -> TokenChecks:
    """
    Read JSON Web Tokens and try well-known signing secrets offline.
    """

    return await observations.tokens(vault_id, payload)
