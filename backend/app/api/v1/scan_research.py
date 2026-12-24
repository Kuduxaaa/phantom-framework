"""
The research stage of scans: its model, what it thought and did, and the
user's say in it.
"""

from fastapi import APIRouter

from app.api.deps import Scans
from app.api.v1.connections.guard import UserOnly
from app.schemas.scan_research import HypothesisChange, ResearchModel, ResearchModelIn, ResearchSay, ScanResearch
from app.services.scan_research import ScanResearchService
from app.services.scan_research_model import choose, read


router = APIRouter(tags=['scans'], dependencies=UserOnly)


def service(scans: Scans) -> ScanResearchService:
    return ScanResearchService(scans.session, scans.bus, scans.runner, scans.registry)


@router.get('/scan-research-model', response_model=ResearchModel)
async def get_model(scans: Scans) -> ResearchModel:
    """
    The model scans research with.
    """

    return await read(scans.session)


@router.put('/scan-research-model', response_model=ResearchModel)
async def put_model(payload: ResearchModelIn, scans: Scans) -> ResearchModel:
    """
    Choose the model and agree to share what a scan reads with its
    provider, or choose none.
    """

    return await choose(scans.session, scans.bus, payload)


@router.get('/vaults/{vault_id}/scans/{scan_id}/research', response_model=ScanResearch)
async def get_research(vault_id: int, scan_id: int, scans: Scans) -> ScanResearch:
    """
    The hypotheses of a scan, its steps and what waits for the user.
    """

    return await service(scans).read(vault_id, scan_id)


@router.post('/vaults/{vault_id}/scans/{scan_id}/research/messages', response_model=ScanResearch)
async def say(vault_id: int, scan_id: int, payload: ResearchSay, scans: Scans) -> ScanResearch:
    """
    Tell the running research something; it reads it before its next step.
    """

    return await service(scans).say(vault_id, scan_id, payload.text)


@router.patch('/vaults/{vault_id}/scans/{scan_id}/research/hypotheses/{hypothesis_id}', response_model=ScanResearch)
async def change(vault_id: int, scan_id: int, hypothesis_id: int, payload: HypothesisChange, scans: Scans) -> ScanResearch:
    """
    Test a hypothesis next, or leave it out.
    """

    return await service(scans).change(vault_id, scan_id, hypothesis_id, payload.action)


@router.post('/vaults/{vault_id}/scans/{scan_id}/research/hypotheses/{hypothesis_id}/answer', response_model=ScanResearch)
async def answer(vault_id: int, scan_id: int, hypothesis_id: int, payload: ResearchSay, scans: Scans) -> ScanResearch:
    """
    Answer the question a test asked.
    """

    return await service(scans).answer(vault_id, scan_id, hypothesis_id, payload.text)
