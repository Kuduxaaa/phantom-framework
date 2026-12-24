"""
The research browser (`docs/guides/research-browser.md`).

At most one browser runs, with its own profile directory
under BROWSER_DIR, sending its traffic through Phantom's proxy. It is
launched only while the proxy captures into that workspace, so what the
researcher does in it lands in that workspace's history. Stopping it ends
the process; deleting the profile removes its directory (cookies,
history, cache), only while it is stopped. The workstation stops every
browser it started when it shuts down.
"""

import asyncio
import shutil
import subprocess
import time

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from app.core.browser.launch import arguments, find_executable, free_port, has_display
from app.core.exceptions import InvalidStateError, ServiceUnavailableError
from app.utils.logger import logger


STOP_SECONDS = 5.0

START_URL = 'http://phantom/'


@dataclass
class BrowserSession:
    process:    subprocess.Popen
    debug_port: int
    profile:    Path
    executable: str
    started_at: datetime

    @property
    def running(self) -> bool:
        return self.process.poll() is None


class BrowserRuntime:
    """
    Launches and tracks the research browsers.

    Attributes:
        root: Directory holding the profile directory.
        explicit: The configured executable (PHANTOM_BROWSER), if any.
        headless: Launch without a window (servers and tests).
    """

    def __init__(self, root: Path, explicit: Optional[str], headless: bool, proxy):
        self.root = root
        self.explicit = explicit
        self.headless = headless
        self.proxy = proxy
        self._session: Optional[BrowserSession] = None

    def executable(self) -> Optional[str]:
        return find_executable(self.explicit)

    def profile_of(self) -> Path:
        return self.root / 'research'

    def session(self) -> Optional[BrowserSession]:
        current = self._session

        if current is not None and not current.running:
            self._session = None

            return None

        return current

    def sessions(self) -> List[BrowserSession]:
        return [session] if (session := self.session()) is not None else []

    async def open(self) -> BrowserSession:
        """
        Start the workspace's browser, or return the one already running.
        Its traffic goes through the proxy, so capturing starts first when
        it is off.

        Raises:
            ServiceUnavailableError: The proxy cannot listen, or no browser
                found, or no display.
        """

        if self.session() is None and not self.proxy.status().running:
            await self.proxy.start()

        return self.launch()

    def launch(self, start_url: str = START_URL) -> BrowserSession:
        """
        Start the workspace's browser, or return the one already running.

        Raises:
            InvalidStateError: The proxy is not capturing into this workspace.
            ServiceUnavailableError: No browser found, or no display.
        """

        running = self.session()

        if running is not None:
            return running

        status = self.proxy.status()

        if not status.running:
            raise InvalidStateError('Start capturing into this workspace first: the research browser sends its traffic through the proxy', details={})

        executable = self.executable()

        if executable is None:
            raise ServiceUnavailableError('No Chrome, Chromium, Edge, Brave or Vivaldi found; install one or set PHANTOM_BROWSER to its path')

        if not self.headless and not has_display():
            raise ServiceUnavailableError('No display to show a browser window on (set DISPLAY, or run Phantom on a desktop)')

        profile = self.profile_of()
        profile.mkdir(parents=True, exist_ok=True)

        port = free_port()
        command = [executable, *arguments(profile, f'127.0.0.1:{status.bind_port}', port, self.proxy.certs.leaf_pin, start_url, self.headless)]
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

        session = BrowserSession(process, port, profile, executable, datetime.now(timezone.utc))
        self._session = session
        logger.info('Research browser started (pid %d)', process.pid)

        return session

    def stop(self) -> bool:
        """
        End the workspace's browser; False when none was running.
        """

        session, self._session = self._session, None

        if session is None or not session.running:
            return False

        session.process.terminate()

        try:
            session.process.wait(timeout=STOP_SECONDS)

        except subprocess.TimeoutExpired:
            session.process.kill()
            session.process.wait(timeout=STOP_SECONDS)

        return True

    def delete_profile(self) -> bool:
        """
        Remove the workspace's profile directory; False when there was none.

        Raises:
            InvalidStateError: The browser is still running.
        """

        if self.session() is not None:
            raise InvalidStateError('Close the research browser before deleting its profile', details={})

        profile = self.profile_of()

        if not profile.is_dir() or profile.parent != self.root:
            return False

        for attempt in range(5):
            try:
                shutil.rmtree(profile)

                return True

            except OSError:
                time.sleep(0.2 * (attempt + 1))

        shutil.rmtree(profile)

        return True

    async def close(self) -> None:
        """
        Stop every browser this workstation started.
        """

        await asyncio.to_thread(self.stop)
