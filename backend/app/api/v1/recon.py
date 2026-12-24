"""
Recon endpoints (`docs/guides/recon.md`): learn what is public about one
host, and what it answers.
"""

from typing import List

from fastapi import APIRouter, status

from app.api.deps import Recon
from app.schemas.recon import ReconCreate, ReconFindingCreate, ReconFindingRead, ReconRead, ReconSummary


router = APIRouter(prefix='/vaults/{vault_id}/recon', tags=['recon'])


@router.get('', response_model=List[ReconSummary])
async def list_runs(vault_id: int, recon: Recon) -> List[ReconSummary]:
    """
    The vault's runs, newest first.
    """

    return await recon.list(vault_id)


@router.post('', response_model=ReconRead, status_code=status.HTTP_201_CREATED)
async def start_run(vault_id: int, payload: ReconCreate, recon: Recon) -> ReconRead:
    """
    Start a run on a host in scope. With `active` false nothing is sent to
    the host itself.
    """

    return await recon.create(vault_id, payload)


@router.get('/{run_id}', response_model=ReconRead)
async def get_run(vault_id: int, run_id: int, recon: Recon) -> ReconRead:
    """
    A run with everything it has learned so far.
    """

    return await recon.get(vault_id, run_id)


@router.post('/{run_id}/cancel', response_model=ReconRead)
async def cancel_run(vault_id: int, run_id: int, recon: Recon) -> ReconRead:
    """
    Stop a run; what it learned stays.
    """

    return await recon.cancel(vault_id, run_id)


@router.delete('/{run_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_run(vault_id: int, run_id: int, recon: Recon) -> None:
    """
    Delete a run; its assets and findings stay.
    """

    await recon.remove(vault_id, run_id)


@router.post('/{run_id}/findings', response_model=ReconFindingRead, status_code=status.HTTP_201_CREATED)
async def record_finding(vault_id: int, run_id: int, payload: ReconFindingCreate, recon: Recon) -> ReconFindingRead:
    """
    Record one of the run's issues as a finding.
    """

    return await recon.record_finding(vault_id, run_id, payload)
