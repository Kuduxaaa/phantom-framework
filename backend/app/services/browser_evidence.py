"""
Evidence from the research browser (`docs/guides/research-browser.md`).

The open tabs are listed with the traffic they made in the vault (the
latest captured GET of the tab's address, and how many exchanges its
host has), so what the researcher navigated to is tied to History. A
screenshot of a tab is stored in the vault's files; given a finding, it
is attached to it and the tab's captured request is linked to it too,
so the finding keeps the picture and the exchange behind it together.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.browser.cdp import DevTools, Page
from app.core.events import EventBus
from app.core.exceptions import InvalidStateError
from app.models import ProxyFlow
from app.runtime.browser import BrowserRuntime
from app.schemas.browser import BrowserCapture, BrowserCaptureRead, BrowserPage
from app.schemas.files.attachment import AttachmentCreate
from app.services.files.facade import FileServices
from app.services.files.records import single
from app.services.finding_requests import FindingRequestService


DEFAULT_PORTS = {'http': 80, 'https': 443}

MAX_HOST_CHARS = 60


def split_url(url: str) -> Optional[Tuple[str, str, int, str, Optional[str]]]:
    """
    (scheme, host, port, path, query) of an http(s) address, None for
    anything else (about:blank, chrome://, http://phantom/ pages…).
    """

    parts = urlsplit(url)

    if parts.scheme not in DEFAULT_PORTS or not parts.hostname:
        return None

    try:
        port = parts.port or DEFAULT_PORTS[parts.scheme]

    except ValueError:
        return None

    return parts.scheme, parts.hostname.lower(), port, parts.path or '/', parts.query or None


def screenshot_name(page: Page, taken: datetime) -> str:
    """
    A file name that says where and when: `browser-<host>-<UTC time>.png`.
    """

    host = (urlsplit(page.url).hostname or 'page')[:MAX_HOST_CHARS]
    safe = ''.join(char if char.isalnum() or char in '.-' else '-' for char in host)

    return f'browser-{safe}-{taken.strftime("%Y%m%d-%H%M%S")}.png'


class BrowserEvidenceService:
    """
    Pages and screenshots of a vault's research browser.

    Attributes:
        session: Database session of the unit of work.
        bus: Event bus.
        browser: The browser runtime.
        files: The vault file services.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, browser: BrowserRuntime, files: FileServices):
        self.session = session
        self.bus = bus
        self.browser = browser
        self.files = files

    def devtools(self, vault_id: int) -> DevTools:
        """
        The DevTools endpoint of the vault's running browser.

        Raises:
            InvalidStateError: The vault's browser is not open.
        """

        session = self.browser.session(vault_id)

        if session is None:
            raise InvalidStateError('Open the research browser of this workspace first', details={'vault_id': vault_id})

        return DevTools(session.debug_port)

    async def pages(self, vault_id: int) -> List[BrowserPage]:
        """
        The open tabs, each with the vault's captured traffic for it.
        """

        return [await self.linked(vault_id, page) for page in await self.devtools(vault_id).pages()]

    async def linked(self, vault_id: int, page: Page) -> BrowserPage:
        """
        A tab with its latest captured GET and its host's exchange count.
        """

        parts = split_url(page.url)

        if parts is None:
            return BrowserPage(id=page.id, url=page.url, title=page.title)

        scheme, host, port, path, query = parts

        flow_id = (await self.session.execute(
            select(ProxyFlow.id)
            .where(
                ProxyFlow.vault_id == vault_id,
                ProxyFlow.method == 'GET',
                ProxyFlow.scheme == scheme,
                ProxyFlow.host == host,
                ProxyFlow.port == port,
                ProxyFlow.path == path,
                ProxyFlow.query.is_(None) if query is None else ProxyFlow.query == query,
            )
            .order_by(ProxyFlow.id.desc())
            .limit(1)
        )).scalar_one_or_none()

        host_flows = (await self.session.execute(
            select(func.count(ProxyFlow.id)).where(ProxyFlow.vault_id == vault_id, ProxyFlow.host == host)
        )).scalar_one()

        return BrowserPage(id=page.id, url=page.url, title=page.title, flow_id=flow_id, host_flows=host_flows)

    async def capture(self, vault_id: int, payload: BrowserCapture) -> BrowserCaptureRead:
        """
        Screenshot a tab into the vault's files; with a finding, attach
        it there and link the tab's captured request.

        Raises:
            InvalidStateError: The browser is not open or gave no image.
            NotFoundError: The tab is closed, or the finding is not in the
                vault.
        """

        devtools = self.devtools(vault_id)
        tabs: Dict[str, Page] = {page.id: page for page in await devtools.pages()}
        page = tabs.get(payload.page_id)
        image = await devtools.screenshot(payload.page_id)

        if page is None:
            page = Page(id=payload.page_id, url='', title='')

        linked_page = await self.linked(vault_id, page)

        if payload.finding_id is not None:
            await FindingRequestService(self.session, self.bus).get(vault_id, payload.finding_id)

        name = screenshot_name(page, datetime.now(timezone.utc))
        file = await self.files.files.upload(vault_id, name, None, single(image), declared=len(image))

        attachment_id = None
        linked_flow_id = None

        if payload.finding_id is not None:
            note = payload.note or (f'Research browser: {page.url}' if page.url else 'Research browser screenshot')
            attachment, _ = await self.files.attachments.attach(vault_id, AttachmentCreate(file_id=file.id, kind='finding', object_id=payload.finding_id, note=note[:2000]))
            attachment_id = attachment.id

            if linked_page.flow_id is not None:
                await FindingRequestService(self.session, self.bus).link(vault_id, payload.finding_id, linked_page.flow_id, (payload.note or 'Page shown in the research browser screenshot')[:200])
                linked_flow_id = linked_page.flow_id

        return BrowserCaptureRead(file=file, page=linked_page, attachment_id=attachment_id, linked_flow_id=linked_flow_id)
