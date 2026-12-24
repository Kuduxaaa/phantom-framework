"""
One tab under Phantom's control (`docs/guides/research-browser.md`).

On top of the driver's page it keeps what the tab does while it is driven:
the requests it sends, what it writes to the console and the dialogs it
opens (answered at once, because an open dialog stops the page). While
guarded, every request is decided first (`app.core.browser.guard`).
"""

import asyncio
import base64
import time

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Set, Tuple

from app.core.browser.driver import Connection, DriverError, EvaluationError, NavigationError, Page
from app.core.browser.guard import Verdict
from app.core.browser.view import DESCRIBE, FOCUS, LOCATE, SELECT, read_view
from app.core.exceptions import InvalidStateError, NotFoundError


MAX_REQUESTS = 200

MAX_CONSOLE = 50

MAX_TEXT = 500

QUIET_SECONDS = 0.4

SETTLE_SECONDS = 8.0

LOAD_SECONDS = 25.0

ENDLESS = frozenset({'EventSource', 'WebSocket', 'Ping', 'Media'})

Decide = Callable[[str, str, str, Optional[str], bool], Verdict]

Sign = Callable[[str, List[Tuple[str, str]]], Optional[List[Tuple[str, str]]]]


@dataclass
class Activity:
    """
    What the page did during one step.
    """

    requests: List[Dict[str, Any]] = field(default_factory=list)
    console:  List[Dict[str, str]] = field(default_factory=list)
    dialogs:  List[Dict[str, str]] = field(default_factory=list)
    popups:   List[str] = field(default_factory=list)
    dropped:  int = 0

    @property
    def held(self) -> List[Dict[str, Any]]:
        """
        Requests held back until the user approves.
        """

        return [item for item in self.requests if item.get('held')]


class Tab:
    """
    A controlled page.

    Attributes:
        page: The driver's page.
        activity: What happened since `begin`.
        accept: Answer confirm dialogs with OK (the step may change data).
    """

    def __init__(self, page: Page, connection: Connection):
        self.page = page
        self.connection = connection
        self.activity = Activity()
        self.accept = False
        self.size: Optional[Tuple[int, int, float]] = None

        self._decide: Optional[Decide] = None
        self._sign: Optional[Sign] = None
        self._fetching = False
        self._open: Dict[str, Dict[str, Any]] = {}
        self._changed = time.monotonic()
        self._tasks: Set[asyncio.Task] = set()

    @classmethod
    async def attach(cls, connection: Connection, target_id: str) -> 'Tab':
        """
        Take control of an open page.
        """

        tab = cls(await Page.attach(connection, target_id), connection)
        session = tab.page.session

        session.on('Network.requestWillBeSent', tab._sent)
        session.on('Network.responseReceived', tab._received)
        session.on('Network.loadingFinished', tab._finished)
        session.on('Network.loadingFailed', tab._failed)
        session.on('Runtime.consoleAPICalled', tab._logged)
        session.on('Runtime.exceptionThrown', tab._threw)
        session.on('Page.javascriptDialogOpening', tab._dialog)
        session.on('Page.windowOpen', tab._popup)
        session.on('Fetch.requestPaused', tab._paused)

        await session.send('Network.enable', {'maxPostDataSize': 65536})
        await session.send('Runtime.enable')

        return tab

    @property
    def closed(self) -> bool:
        return self.page.closed or self.connection.closed.is_set()

    async def detach(self) -> None:
        """
        Give the page back untouched; it stays open.
        """

        if self.closed:
            return

        try:
            if self._fetching:
                await self.page.session.send('Fetch.disable', timeout=5)

            await self.connection.send('Target.detachFromTarget', {'sessionId': self.page.session.session_id}, timeout=5)

        except (DriverError, TimeoutError):
            pass

    async def guard(self, decide: Optional[Decide], sign: Optional[Sign] = None) -> None:
        """
        Decide every request from now on, and add an account's headers to
        those `sign` answers for; both None lets the page alone again.
        """

        self._decide, self._sign = decide, sign
        wanted = decide is not None or sign is not None

        if wanted != self._fetching:
            await self.page.session.send('Fetch.enable' if wanted else 'Fetch.disable', {'patterns': [{'urlPattern': '*'}]} if wanted else None)
            self._fetching = wanted

    def _spawn(self, work: Awaitable[Any]) -> None:
        async def quiet() -> None:
            try:
                await work

            except (DriverError, TimeoutError):
                pass

        task = asyncio.create_task(quiet())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _note(self, item: Dict[str, Any]) -> None:
        if len(self.activity.requests) < MAX_REQUESTS:
            self.activity.requests.append(item)

        else:
            self.activity.dropped += 1

    def _sent(self, params: Dict[str, Any]) -> None:
        request, key = params['request'], params['requestId']

        if request['url'].startswith(('data:', 'blob:', 'about:', 'chrome')):
            return

        redirected = params.get('redirectResponse')

        if redirected and key in self._open:
            self._open[key]['status'] = redirected.get('status')

        item = {'method': request['method'], 'url': request['url'][:2048], 'kind': params.get('type', 'Other'), 'status': None}
        self._changed = time.monotonic()
        self._open[key] = item
        self._note(item)

    def _received(self, params: Dict[str, Any]) -> None:
        item = self._open.get(params['requestId'])

        if item is not None:
            item['status'] = params['response'].get('status')

    def _finished(self, params: Dict[str, Any]) -> None:
        if self._open.pop(params['requestId'], None) is not None:
            self._changed = time.monotonic()

    def _failed(self, params: Dict[str, Any]) -> None:
        item = self._open.pop(params['requestId'], None)

        if item is not None:
            self._changed = time.monotonic()

            if not params.get('canceled'):
                item.setdefault('error', str(params.get('errorText') or 'failed')[:120])

    def _say(self, level: str, text: str) -> None:
        if len(self.activity.console) < MAX_CONSOLE:
            self.activity.console.append({'level': level, 'text': text[:MAX_TEXT]})

    def _logged(self, params: Dict[str, Any]) -> None:
        self._say(str(params.get('type', 'log')), ' '.join(str(arg.get('value', arg.get('description', ''))) for arg in params.get('args', [])))

    def _threw(self, params: Dict[str, Any]) -> None:
        details = params.get('exceptionDetails', {})
        self._say('error', str(details.get('exception', {}).get('description') or details.get('text') or 'error'))

    def _dialog(self, params: Dict[str, Any]) -> None:
        kind = params.get('type', 'alert')

        if len(self.activity.dialogs) < 20:
            self.activity.dialogs.append({'type': kind, 'message': str(params.get('message', ''))[:MAX_TEXT], 'url': str(params.get('url', ''))[:2048]})

        self._changed = time.monotonic()
        self._spawn(self.page.session.send('Page.handleJavaScriptDialog', {'accept': kind in ('alert', 'beforeunload') or (kind == 'confirm' and self.accept)}, timeout=5))

    def _popup(self, params: Dict[str, Any]) -> None:
        if len(self.activity.popups) < 10:
            self.activity.popups.append(str(params.get('url', ''))[:2048])

    def _paused(self, params: Dict[str, Any]) -> None:
        self._spawn(self._judge(params))

    async def _judge(self, params: Dict[str, Any]) -> None:
        """
        Let a paused request go, or refuse it and say why.
        """

        request, key = params['request'], params['requestId']
        session = self.page.session
        verdict = Verdict(True)

        if self._decide is not None:
            try:
                verdict = self._decide(request['method'], request['url'], params.get('resourceType', 'Other'), request.get('postData'), params.get('frameId') == self.page.main_frame_id)

            except Exception:
                verdict = Verdict(False, 'could not be checked')

        if not verdict.allowed:
            item = self._open.get(params.get('networkId', ''))

            if item is None:
                item = {'method': request['method'], 'url': request['url'][:2048], 'kind': params.get('resourceType', 'Other'), 'status': None}
                self._note(item)

            item.update(error=verdict.reason, blocked=True, **({'held': True} if verdict.held else {}))
            await session.send('Fetch.failRequest', {'requestId': key, 'errorReason': 'BlockedByClient'})

            return

        headers = self._sign(request['url'], list(request.get('headers', {}).items())) if self._sign is not None else None
        await session.send('Fetch.continueRequest', {'requestId': key, **({'headers': [{'name': name, 'value': value} for name, value in headers]} if headers is not None else {})})

    def begin(self) -> None:
        """
        Start collecting for a new step.
        """

        self.activity = Activity()
        self._open = {}
        self._changed = time.monotonic()

    async def settle(self, limit: float = SETTLE_SECONDS) -> None:
        """
        Wait until the page is quiet: loaded, and no request going for a
        moment, or `limit` seconds passed.
        """

        deadline = time.monotonic() + limit
        await asyncio.sleep(0.15)

        while time.monotonic() < deadline and not self.closed:
            going = any(item['kind'] not in ENDLESS for item in self._open.values())

            if not going and time.monotonic() - self._changed >= QUIET_SECONDS:
                try:
                    async with asyncio.timeout(2):
                        if await self.page.evaluate("document.readyState !== 'loading'"):
                            return

                except (DriverError, TimeoutError):
                    pass

            await asyncio.sleep(0.1)

    async def goto(self, url: str) -> None:
        """
        Open an address and wait until it is quiet.

        Raises:
            InvalidStateError: The page could not be opened.
        """

        try:
            await self.page.goto(url, wait_until='domcontentloaded', timeout=LOAD_SECONDS)

        except NavigationError as error:
            refused = next((item['error'] for item in self.activity.requests if item.get('blocked') and item['kind'] == 'Document'), None)

            if 'ERR_ABORTED' in str(error) and refused is None:
                return

            raise InvalidStateError(f'The page did not open: {refused or str(error).split(" at ")[0]}', details={'url': url}) from error

        except TimeoutError:
            pass

        await self.settle()

    async def view(self, text: int = 8000, offset: int = 0) -> Dict[str, Any]:
        """
        What the page shows (`app.core.browser.view`), read again when it
        navigates meanwhile.
        """

        for attempt in range(4):
            try:
                return await read_view(self.page, text, offset)

            except EvaluationError as error:
                if attempt == 3:
                    raise InvalidStateError('The page could not be read', details={'error': str(error)[:200]}) from error

            except DriverError:
                if attempt == 3 or self.closed:
                    raise

            await asyncio.sleep(0.3)

        raise InvalidStateError('The page could not be read')

    async def describe(self, ref: str) -> Dict[str, Any]:
        """
        What an element is and what acting on it does.

        Raises:
            NotFoundError: The reference is from an older view.
        """

        found = await self.page.evaluate(DESCRIBE, ref)

        if found is None:
            raise NotFoundError('Element (read the page again for new references)', ref)

        return found

    async def point(self, ref: str) -> Tuple[float, float]:
        """
        Scroll to an element and give its centre.
        """

        box = await self.page.evaluate(LOCATE, ref)

        if box is None:
            raise NotFoundError('Element (read the page again for new references)', ref)

        if not box:
            raise InvalidStateError('The element is not visible now', details={'ref': ref})

        return box['x'], box['y']

    async def click(self, ref: str) -> None:
        x, y = await self.point(ref)
        await self.page.mouse.click(x, y, delay=0.04)

    async def hover(self, ref: str) -> None:
        x, y = await self.point(ref)
        await self.page.mouse.move(x, y)

    async def fill(self, ref: str, value: str) -> None:
        """
        Replace what a field holds.
        """

        await self.point(ref)

        if not await self.page.evaluate(FOCUS, ref):
            raise NotFoundError('Element (read the page again for new references)', ref)

        await self.page.keyboard.press('Backspace')

        if value:
            await self.page.keyboard.insert_text(value)

    async def select(self, ref: str, value: str) -> None:
        if not await self.page.evaluate(SELECT, {'ref': ref, 'value': value}):
            raise NotFoundError('Option', value)

    async def press(self, key: str, ref: Optional[str] = None) -> None:
        if ref is not None and not await self.page.evaluate(FOCUS, ref):
            raise NotFoundError('Element (read the page again for new references)', ref)

        await self.page.keyboard.press(key)

    async def scroll(self, down: bool = True) -> None:
        await self.page.evaluate(f'window.scrollBy({{top: innerHeight * {0.85 if down else -0.85}, behavior: "instant"}})')

    async def history(self, step: int) -> bool:
        """
        Go back (-1) or forward (1); False when there is nowhere to go.
        """

        state = await self.page.session.send('Page.getNavigationHistory')
        index = state['currentIndex'] + step

        if not 0 <= index < len(state['entries']):
            return False

        await self.page.session.send('Page.navigateToHistoryEntry', {'entryId': state['entries'][index]['id']})

        return True

    async def fit(self, width: int, height: int, scale: float) -> None:
        """
        Lay the page out for a view of this size (a browser without a
        window), at the screen's pixel density.
        """

        if self.size != (width, height, scale):
            await self.page.session.send('Emulation.setDeviceMetricsOverride', {'width': width, 'height': height, 'deviceScaleFactor': scale, 'mobile': False})
            self.size = (width, height, scale)

    async def picture(self, quality: int = 70) -> bytes:
        """
        A JPEG of what the tab shows.
        """

        result = await self.page.session.send('Page.captureScreenshot', {'format': 'jpeg', 'quality': quality, 'captureBeyondViewport': False}, timeout=10)

        return base64.b64decode(result['data'])


def header_pairs(headers: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """
    Request headers Chrome accepts back from a paused request.
    """

    return [(name, value) for name, value in headers if name.lower() not in ('host', 'content-length', 'connection')]
