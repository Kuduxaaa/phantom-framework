"""
A scan limited to so many requests a second, and what the history keeps of
the requests a scan sends.
"""

import asyncio
import time

from app.core.pacing import Pacer, pace_of
from app.core.scope import ScopePolicy
from app.engines.http import ScopedHTTPClient
from tests.intruder_support import target_server


def test_parallel_requests_leave_at_the_pace() -> None:
    """
    Ten at once under 20 a second take at least the nine gaps between
    them, and no two leave closer than a gap.
    """

    async def run(port: int) -> None:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5, pace=Pacer(20).wait)

        try:
            await asyncio.gather(*[client.request('GET', f'http://127.0.0.1:{port}/ok') for _ in range(10)])

        finally:
            await client.close()

    with target_server() as server:
        started = time.monotonic()
        asyncio.run(run(server.port))

        assert time.monotonic() - started >= 0.44 and len(server.received) == 10


def test_no_rate_is_no_wait() -> None:
    assert pace_of(None) is None


def test_the_recorder_gets_the_headers_that_went_out() -> None:
    """
    The client's own headers (Host, User-Agent) are part of the request, not
    only those the scan added; they stay out of the engines' answer.
    """

    kept = []

    async def record(exchange: dict) -> None:
        kept.append(dict(exchange['headers']))

    async def run(port: int) -> dict:
        client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=5, recorder=record, headers={'X-Scan': '1'})

        try:
            return await client.request('GET', f'http://127.0.0.1:{port}/ok')

        finally:
            await client.close()

    with target_server() as server:
        answer = asyncio.run(run(server.port))

        assert kept[0]['Host'] == f'127.0.0.1:{server.port}' and kept[0]['X-Scan'] == '1' and 'User-Agent' in kept[0]
        assert 'sent_headers' not in answer
