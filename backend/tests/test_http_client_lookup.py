"""
httpcore asks for `sniffio` several times on every request. When the package
is missing, each time searches the whole import path on the event loop, and
a scan then holds up everything else the backend serves.
"""

import asyncio
import sys

from pathlib import Path

from httpcore._synchronization import current_async_library


async def used_library() -> str:
    """
    The library httpcore finds inside a running loop.
    """

    return current_async_library()


def test_the_lookup_is_answered_from_loaded_modules() -> None:
    """
    One lookup leaves the module loaded, so the next ones search nothing.
    """

    assert asyncio.run(used_library()) == 'asyncio'
    assert 'sniffio' in sys.modules


def test_the_package_is_a_stated_requirement() -> None:
    """
    Nothing else pulls it in, so both dependency files name it.
    """

    backend = Path(__file__).resolve().parents[1]

    assert 'sniffio' in (backend / 'requirements.txt').read_text(encoding='utf-8')
    assert 'sniffio' in (backend / 'requirements.lock').read_text(encoding='utf-8')
