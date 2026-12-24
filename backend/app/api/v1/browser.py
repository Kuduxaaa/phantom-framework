"""
The research browser (`docs/guides/research-browser.md`).
Launching a browser on the workstation is the user's action: agent
tokens are refused. Its open tabs, linked to the workspace's captured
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
    return BrowserSessionRead(pid=session.process.pid, profile=str(session.profile), executable=session.executable, started_at=session.started_at)


def status_of(runtime: BrowserRuntime) -> BrowserStatus:
    return BrowserStatus(executable=runtime.executable(), headless=runtime.headless, sessions=[read(item) for item in runtime.sessions()], profile=runtime.profile_of().is_dir())


def refuse_agents() -> None:
    if in_agent_call():
        raise PermissionDeniedError('The research browser is opened and closed by the user')


@router.get('/browser', response_model=BrowserStatus)
async def browser_status(container: ContainerDep) -> BrowserStatus:
    """
    The browser that would be launched, the running research browsers and
    the workspace that have a profile.
    """

    return status_of(container.browser)


@router.post('/browser', response_model=BrowserSessionRead)
async def launch_browser(container: ContainerDep) -> BrowserSessionRead:
    """
    Open the workspace's research browser (or return the running one). The
    proxy must be capturing into this workspace.
    """

    refuse_agents()
    session = read(container.browser.launch())
    await container.drive.announce()

    return session


@router.delete('/browser', status_code=204)
async def stop_browser(container: ContainerDep) -> Response:
    """
    Close the workspace's research browser.
    """

    refuse_agents()
    await container.drive.forget()
    container.browser.stop()
    await container.drive.announce()

    return Response(status_code=204)


@router.delete('/browser/profile', status_code=204)
async def delete_browser_profile(container: ContainerDep) -> Response:
    """
    Delete the workspace's browser profile (cookies, history, cache); the
    browser must be closed.
    """

    refuse_agents()
    container.browser.delete_profile()

    return Response(status_code=204)


@router.get('/browser/pages', response_model=List[BrowserPage])
async def browser_pages(request: Request, session: SessionDep, container: ContainerDep, files: Files) -> List[BrowserPage]:
    """
    The open tabs of the workspace's research browser, each with its latest
    captured GET and its host's exchange count in the workspace.
    """

    refuse_agents()
    refuse_agent_transport(request, 'browser', 'The research browser')

    return await BrowserEvidenceService(session, container.bus, container.browser, files).pages()


@router.post('/browser/screenshots', response_model=BrowserCaptureRead, status_code=201)
async def browser_screenshot(payload: BrowserCapture, request: Request, session: SessionDep, container: ContainerDep, files: Files) -> BrowserCaptureRead:
    """
    Screenshot a tab into the workspace's files; with `finding_id`, attach it
    to the finding and link the tab's captured request.
    """

    refuse_agents()
    refuse_agent_transport(request, 'browser', 'The research browser')

    return await BrowserEvidenceService(session, container.bus, container.browser, files).capture(payload)
