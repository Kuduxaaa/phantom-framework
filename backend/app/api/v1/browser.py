"""
The research browser of each vault (`docs/guides/research-browser.md`).
Launching a browser on the workstation is the user's action: agent
tokens are refused. Its open tabs, linked to the vault's captured
traffic, and screenshots of them kept as evidence are the user's too.
"""

from typing import List

from fastapi import APIRouter, Request, Response

from app.api.deps import ContainerDep, Files, SessionDep
from app.api.v1.settings import refuse_agent_transport
from app.core.agents.context import in_agent_call
from app.core.exceptions import PermissionDeniedError
from app.runtime.browser import BrowserRuntime, BrowserSession
from app.schemas.browser import BrowserCapture, BrowserCaptureRead, BrowserPage, BrowserSessionRead, BrowserStatus
from app.services.browser_evidence import BrowserEvidenceService


router = APIRouter(tags=['browser'])


def read(session: BrowserSession) -> BrowserSessionRead:
    return BrowserSessionRead(vault_id=session.vault_id, pid=session.process.pid, profile=str(session.profile), executable=session.executable, started_at=session.started_at)


def status_of(runtime: BrowserRuntime) -> BrowserStatus:
    profiles = sorted(int(path.name.split('-', 1)[1]) for path in runtime.root.glob('vault-*') if path.is_dir() and path.name.split('-', 1)[1].isdigit()) if runtime.root.is_dir() else []

    return BrowserStatus(executable=runtime.executable(), headless=runtime.headless, sessions=[read(item) for item in runtime.sessions()], profiles=profiles)


def refuse_agents() -> None:
    if in_agent_call():
        raise PermissionDeniedError('The research browser is opened and closed by the user')


@router.get('/browser', response_model=BrowserStatus)
async def browser_status(container: ContainerDep) -> BrowserStatus:
    """
    The browser that would be launched, the running research browsers and
    the vaults that have a profile.
    """

    return status_of(container.browser)


@router.post('/vaults/{vault_id}/browser', response_model=BrowserSessionRead)
async def launch_browser(vault_id: int, container: ContainerDep) -> BrowserSessionRead:
    """
    Open the vault's research browser (or return the running one). The
    proxy must be capturing into this vault.
    """

    refuse_agents()
    session = read(container.browser.launch(vault_id))
    await container.drive.announce(vault_id)

    return session


@router.delete('/vaults/{vault_id}/browser', status_code=204)
async def stop_browser(vault_id: int, container: ContainerDep) -> Response:
    """
    Close the vault's research browser.
    """

    refuse_agents()
    await container.drive.forget(vault_id)
    container.browser.stop(vault_id)
    await container.drive.announce(vault_id)

    return Response(status_code=204)


@router.delete('/vaults/{vault_id}/browser/profile', status_code=204)
async def delete_browser_profile(vault_id: int, container: ContainerDep) -> Response:
    """
    Delete the vault's browser profile (cookies, history, cache); the
    browser must be closed.
    """

    refuse_agents()
    container.browser.delete_profile(vault_id)

    return Response(status_code=204)


@router.get('/vaults/{vault_id}/browser/pages', response_model=List[BrowserPage])
async def browser_pages(vault_id: int, request: Request, session: SessionDep, container: ContainerDep, files: Files) -> List[BrowserPage]:
    """
    The open tabs of the vault's research browser, each with its latest
    captured GET and its host's exchange count in the vault.
    """

    refuse_agents()
    refuse_agent_transport(request, 'browser', 'The research browser')

    return await BrowserEvidenceService(session, container.bus, container.browser, files).pages(vault_id)


@router.post('/vaults/{vault_id}/browser/screenshots', response_model=BrowserCaptureRead, status_code=201)
async def browser_screenshot(vault_id: int, payload: BrowserCapture, request: Request, session: SessionDep, container: ContainerDep, files: Files) -> BrowserCaptureRead:
    """
    Screenshot a tab into the vault's files; with `finding_id`, attach it
    to the finding and link the tab's captured request.
    """

    refuse_agents()
    refuse_agent_transport(request, 'browser', 'The research browser')

    return await BrowserEvidenceService(session, container.bus, container.browser, files).capture(vault_id, payload)
