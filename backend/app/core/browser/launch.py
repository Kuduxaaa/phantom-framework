"""
Launching Phantom's research browser (`docs/guides/research-browser.md`,
`docs/design/browser-audit.md`).

A Chrome or Chromium of the system runs with a profile of its own per
workspace, its traffic sent through Phantom's proxy (loopback included, so
local labs are captured too), Phantom's per-host certificates accepted
by their key pin instead of a CA installed in the system, the DevTools
port bound to loopback only, and Chrome's own background traffic
(sync, component updates, field trials) turned off so the history holds
what the researcher did. Pure functions, apart from probing the
filesystem for an executable.
"""

import glob
import os
import shutil
import socket
import sys

from pathlib import Path
from typing import List, Optional


NAMES = ('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'chrome', 'msedge', 'microsoft-edge', 'brave-browser', 'brave', 'vivaldi')

WINDOWS_PATHS = (
    r'%ProgramFiles%\Google\Chrome\Application\chrome.exe',
    r'%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe',
    r'%LocalAppData%\Google\Chrome\Application\chrome.exe',
    r'%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe',
    r'%ProgramFiles%\Microsoft\Edge\Application\msedge.exe',
    r'%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe',
    r'%ProgramFiles(x86)%\BraveSoftware\Brave-Browser\Application\brave.exe',
    r'%LocalAppData%\BraveSoftware\Brave-Browser\Application\brave.exe',
    r'%LocalAppData%\Vivaldi\Application\vivaldi.exe',
)

MAC_PATHS = (
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
    '/Applications/Vivaldi.app/Contents/MacOS/Vivaldi',
)

PLAYWRIGHT = ('~/AppData/Local/ms-playwright/chromium-*/chrome-win*/chrome.exe', '~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome', '~/Library/Caches/ms-playwright/chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium')


def find_executable(explicit: Optional[str] = None) -> Optional[str]:
    """
    The browser to launch: `explicit` (PHANTOM_BROWSER) when it exists,
    else a Chrome, Chromium, Edge, Brave or Vivaldi on the PATH or in its usual place,
    else a Chromium that Playwright downloaded.
    """

    if explicit:
        return explicit if os.path.isfile(explicit) else None

    for name in NAMES:
        found = shutil.which(name)

        if found:
            return found

    candidates = [os.path.expandvars(path) for path in WINDOWS_PATHS] if sys.platform == 'win32' else list(MAC_PATHS)

    for path in candidates:
        if os.path.isfile(path):
            return path

    for pattern in PLAYWRIGHT:
        matches = sorted(glob.glob(os.path.expanduser(pattern)))

        if matches:
            return matches[-1]

    return None


def free_port() -> int:
    """
    A free TCP port on loopback for the DevTools endpoint.
    """

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(('127.0.0.1', 0))

        return probe.getsockname()[1]


VENDOR_HOSTS = (
    'static.ads.brave.com', 'variations.brave.com', 'go-updater.brave.com', 'componentupdater.brave.com', 'safebrowsing.brave.com',
    'update.googleapis.com', 'clients2.google.com', 'safebrowsing.googleapis.com', 'optimizationguide-pa.googleapis.com',
    'content-autofill.googleapis.com', 'edge.microsoft.com', 'config.edge.skype.com',
)
"""
Services the browser itself calls in the background. They go around the
proxy, so the history holds what the pages asked for.
"""


def arguments(profile: Path, proxy: str, debug_port: int, pin: str, start_url: str, headless: bool = False) -> List[str]:
    """
    The command line after the executable.

    Args:
        profile: The workspace's profile directory.
        proxy: Phantom's proxy as `host:port`.
        debug_port: Loopback DevTools port.
        pin: SPKI pin of Phantom's per-host certificates.
        start_url: The first page.
        headless: Without a window (servers and tests).
    """

    args = [
        f'--user-data-dir={profile}',
        f'--proxy-server=http://{proxy}',
        f'--proxy-bypass-list={";".join(("<-loopback>", *VENDOR_HOSTS))}',
        f'--ignore-certificate-errors-spki-list={pin}',
        f'--remote-debugging-port={debug_port}',
        '--remote-debugging-address=127.0.0.1',
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-background-networking',
        '--disable-component-update',
        '--disable-sync',
        '--disable-features=OptimizationHints,MediaRouter,Translate',
        '--metrics-recording-only',
        '--disable-backgrounding-occluded-windows',
        '--disable-renderer-backgrounding',
    ]

    if headless:
        args.append('--headless=new')

    return [*args, start_url]


def has_display() -> bool:
    """
    Whether a window can be shown (always on Windows and macOS; on Linux
    an X11 or Wayland display must be set).
    """

    return sys.platform in ('win32', 'darwin') or bool(os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY'))
