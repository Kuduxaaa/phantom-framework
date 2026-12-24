"""
Browser sessions, live view and steps
(`docs/guides/research-browser.md`).
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, Query, Response, status

from app.api.deps import BrowserDrive
from app.schemas.browser_drive import (
    BrowserAccountSave,
    BrowserAct,
    BrowserControl,
    BrowserDriveRead,
    BrowserEvidenceRead,
    BrowserInput,
    BrowserOpen,
    BrowserProof,
    BrowserResult,
    BrowserSeatCreate,
    BrowserSeatRead,
    BrowserStepEvidence,
    BrowserStepRead,
)
from app.schemas.session_profiles import SessionProfileRead


router = APIRouter(prefix='/vaults/{vault_id}', tags=['browser'])

PICTURE = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}


@router.get('/browser/sessions', response_model=BrowserDriveRead)
async def browser_sessions(vault_id: int, drive: BrowserDrive) -> BrowserDriveRead:
    """
    The browser's sessions and who drives them.
    """

    return await drive.state(vault_id)


@router.post('/browser/sessions', response_model=BrowserSeatRead, status_code=status.HTTP_201_CREATED)
async def open_browser_session(vault_id: int, payload: BrowserSeatCreate, drive: BrowserDrive) -> BrowserSeatRead:
    """
    Open an isolated session, opening the browser when it is closed.
    """

    return await drive.open_session(vault_id, payload)


@router.delete('/browser/sessions/{name}', status_code=status.HTTP_204_NO_CONTENT)
async def close_browser_session(vault_id: int, name: str, drive: BrowserDrive) -> None:
    """
    Close an isolated session; its cookies are gone.
    """

    await drive.close_session(vault_id, name)


@router.post('/browser/sessions/{name}/control', response_model=BrowserSeatRead)
async def control_browser_session(vault_id: int, name: str, payload: BrowserControl, drive: BrowserDrive) -> BrowserSeatRead:
    """
    Take a session over from the agent, or give it back.
    """

    return await drive.control(vault_id, name, payload)


@router.post('/browser/sessions/{name}/open', response_model=BrowserResult)
async def browser_open(vault_id: int, name: str, payload: BrowserOpen, drive: BrowserDrive) -> BrowserResult:
    """
    Open an address in a session.
    """

    return await drive.open(vault_id, name, payload)


@router.post('/browser/sessions/{name}/act', response_model=BrowserResult)
async def browser_act(vault_id: int, name: str, payload: BrowserAct, drive: BrowserDrive) -> BrowserResult:
    """
    One action on the page.
    """

    return await drive.act(vault_id, name, payload)


@router.get('/browser/sessions/{name}/screen', response_class=Response)
async def browser_screen(
    vault_id: int,
    name:     str,
    drive:    BrowserDrive,
    width:    Annotated[Optional[int], Query(ge=320, le=3840)] = None,
    height:   Annotated[Optional[int], Query(ge=240, le=2160)] = None,
    scale:    Annotated[float, Query(ge=1, le=3)] = 1,
) -> Response:
    """
    A JPEG of what the session shows now, laid out for the view's size
    when the browser has no window of its own.
    """

    return Response(await drive.screen(vault_id, name, (width, height, scale) if width and height else None), media_type='image/jpeg', headers=PICTURE)


@router.post('/browser/sessions/{name}/input', status_code=status.HTTP_204_NO_CONTENT)
async def browser_input(vault_id: int, name: str, payload: BrowserInput, drive: BrowserDrive) -> None:
    """
    A click, text or key of the user in the live view.
    """

    await drive.input(vault_id, name, payload)


@router.post('/browser/sessions/{name}/account', response_model=SessionProfileRead)
async def save_browser_account(vault_id: int, name: str, payload: BrowserAccountSave, drive: BrowserDrive) -> SessionProfileRead:
    """
    Keep the session's sign-in as a session account.
    """

    return await drive.save_account(vault_id, name, payload)


@router.get('/browser/steps', response_model=List[BrowserStepRead])
async def browser_steps(
    vault_id: int,
    drive:    BrowserDrive,
    session:  Annotated[Optional[str], Query(max_length=64)] = None,
    limit:    Annotated[int, Query(ge=1, le=200)] = 60,
    before:   Annotated[Optional[int], Query(ge=1)] = None,
) -> List[BrowserStepRead]:
    """
    What was done, newest first.
    """

    return await drive.steps(vault_id, session, limit, before)


@router.get('/browser/steps/{step_id}/picture', response_class=Response)
async def browser_step_picture(vault_id: int, step_id: int, drive: BrowserDrive) -> Response:
    """
    The picture kept with a step.
    """

    return Response(await drive.step_picture(vault_id, step_id), media_type='image/jpeg', headers=PICTURE)


@router.post('/browser/steps/{step_id}/evidence', response_model=BrowserEvidenceRead)
async def browser_step_evidence(vault_id: int, step_id: int, payload: BrowserStepEvidence, drive: BrowserDrive) -> BrowserEvidenceRead:
    """
    Attach a step's picture and requests to a finding.
    """

    return await drive.evidence(vault_id, step_id, payload)


@router.post('/findings/{finding_id}/browser-proof', response_model=BrowserProof)
async def browser_proof(vault_id: int, finding_id: int, drive: BrowserDrive) -> BrowserProof:
    """
    Open a finding's address and see whether its code runs.
    """

    return await drive.prove(vault_id, finding_id)
