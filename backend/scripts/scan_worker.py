"""
A scan worker for a private execution environment
(`docs/guides/execution-environments.md`).

    PHANTOM_WORKER_TOKEN=phx_... python -m scripts.scan_worker --server https://phantom.example.com

It runs Phantom's own scan engines where it is started, so it reaches
what that machine reaches, and checks each request three ways before
sending: the scope (as on the workstation), the environment's
networks (every address the host resolves to must be inside them), and
the engagement rules (requests are leased from the server in
small batches, so budgets, windows and the emergency stop hold). It
polls for queued scans of its environment, reports log, progress and
findings as it goes, stops when the user cancels, and gives back unused
requests at the end. History recording is not available remotely.
"""

import argparse
import asyncio
import os
import socket
import sys
import time

from typing import Any, Dict, Optional, Sequence

import httpx

from app.core.environments import allows
from app.core.pacing import pace_of
from app.core.scope import ScopePolicy, extract_host
from app.engines import FindingReport, ScanContext
from app.engines.http import MAX_REDIRECTS, ScopedHTTPClient
from app.engines.registry import engine_registry


LEASE = 25
POLL_SECONDS = 5.0
PROGRESS_SECONDS = 0.5


class Cancelled(Exception):
    """
    The user cancelled the scan.
    """


class Server:
    """
    The Phantom server, reached with the environment's token.
    """

    def __init__(self, base: str, token: str, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.client = httpx.AsyncClient(
            base_url = base.rstrip('/') + '/api/v1/workers',
            headers  = {'Authorization': f'Bearer {token}', 'User-Agent': 'Phantom-Worker/1'},
            timeout  = 30.0,
            transport = transport,
        )

    async def post(self, path: str, body: Any = None) -> Any:
        response = await self.client.post(path, json=body if body is not None else {})
        response.raise_for_status()

        return response.json()

    async def close(self) -> None:
        await self.client.aclose()


def addresses_of(host: str) -> Sequence[str]:
    name = host.strip('[]')

    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(name, None)})

    except socket.gaierror:
        return []


class WorkerHTTPClient(ScopedHTTPClient):
    """
    The scope client with the environment's networks and leased
    admission from the server.
    """

    def __init__(self, policy: ScopePolicy, networks: Sequence[str], lease: Any, **kwargs: Any):
        super().__init__(policy, admission=self.take, **kwargs)

        self.networks = list(networks)
        self.leased = 0
        self.lease_more = lease
        self.refusal: Optional[str] = None
        self.outside: set = set()

    def take(self) -> Optional[str]:
        if self.leased > 0:
            self.leased -= 1

            return None

        return self.refusal or 'no admitted requests left'

    async def request(self, method: str, url: str, **kwargs: Any) -> Dict[str, Any]:
        if self.leased <= MAX_REDIRECTS and self.refusal is None:
            granted, refused = await self.lease_more(LEASE)
            self.leased += granted
            self.refusal = refused

        return await super().request(method, url, **kwargs)

    async def _sent(self, method: str, url: str, headers: Optional[Dict[str, str]], body: Optional[str]) -> Dict[str, Any]:
        host = extract_host(url)
        addresses = await asyncio.to_thread(addresses_of, host)

        if not addresses or not all(allows(self.networks, address) for address in addresses):
            self.outside.add(host)

            return {'url': url, 'status_code': 0, 'headers': {}, 'body': '', 'raw': '', 'error': 'blocked: outside the environment\'s networks', 'blocked': True}

        return await super()._sent(method, url, headers, body)


async def run_scan(server: Server, claim: Dict[str, Any]) -> None:
    """
    Run one claimed scan and report how it ended.
    """

    scan_id = claim['scan_id']
    base = f'/scans/{scan_id}'
    cancelled = asyncio.Event()
    last_progress = 0.0

    async def checked(path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        answer = await server.post(base + path, body)

        if answer.get('cancelled'):
            cancelled.set()
            raise Cancelled()

        return answer

    async def lease(count: int):
        answer = await checked('/lease', {'count': count})

        return answer['granted'], answer.get('refused')

    async def on_log(level: str, text: str) -> None:
        await checked('/log', {'level': level if level in ('info', 'warn', 'error') else 'info', 'text': text[:2000]})

    async def on_progress(stage: str, done: int, total: int) -> None:
        nonlocal last_progress

        if done < total and time.monotonic() - last_progress < PROGRESS_SECONDS:
            return

        last_progress = time.monotonic()
        await checked('/progress', {'stage': stage[:40], 'done': done, 'total': total})

    async def on_finding(report: FindingReport) -> None:
        await checked('/findings', {key: getattr(report, key) for key in (
            'title', 'severity', 'affected_url', 'signature_pk', 'description', 'remediation', 'affected_parameter', 'cwe_id', 'evidence', 'confidence',
        )})

    config = claim['config']
    options = config.get('http', {})
    http = WorkerHTTPClient(
        ScopePolicy.from_rules(claim['scope']),
        claim['networks'],
        lease,
        timeout          = int(options.get('timeout', 15)),
        follow_redirects = bool(options.get('follow_redirects', False)),
        headers          = dict(options.get('headers', {})),
        pace             = pace_of(options.get('requests_per_second')),
    )
    context = ScanContext(scan_id=scan_id, base_url=claim['base_url'], config=config, http=http, on_log=on_log, on_progress=on_progress, on_finding=on_finding)
    context.inputs['signatures'] = claim.get('signatures') or []

    summary: Dict[str, Any] = {}
    status, error = 'completed', None

    try:
        if options.get('record_history'):
            await on_log('warn', 'History recording is not available in an execution environment; requests are not kept')

        for engine in engine_registry.pipeline(list(config.get('engines', []))):
            await on_log('info', f'Stage: {engine.title}')
            summary[engine.name] = await engine.run(context)

        if http.blocked_hosts:
            summary['blocked_hosts'] = sorted(http.blocked_hosts)

        if http.outside:
            summary['outside_networks'] = sorted(http.outside)
            await on_log('warn', f'Refused {len(http.outside)} host(s) outside the environment\'s networks')

    except Cancelled:
        status = 'cancelled'

    except Exception as failure:
        status, error = 'failed', str(failure) or failure.__class__.__name__

    finally:
        await http.close()

    if cancelled.is_set():
        status = 'cancelled'

    await server.post(base + '/complete', {'status': status, 'error': error, 'summary': summary, 'unused': http.leased})


async def work(base: str, token: str, once: bool = False, transport: Optional[httpx.AsyncBaseTransport] = None) -> int:
    """
    Claim and run scans until stopped; with `once`, handle at most one.

    Returns:
        How many scans ran.
    """

    server = Server(base, token, transport)
    done = 0

    try:
        while True:
            claim = await server.post('/claim')

            if claim:
                await run_scan(server, claim)
                done += 1

            if once:
                return done

            if not claim:
                await asyncio.sleep(POLL_SECONDS)

    finally:
        await server.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='python -m scripts.scan_worker', description='Run scans for a Phantom private execution environment.')
    parser.add_argument('--server', required=True, help='the Phantom address, for example https://phantom.example.com')
    parser.add_argument('--once', action='store_true', help='handle at most one scan, then exit')
    args = parser.parse_args(argv)
    token = os.environ.get('PHANTOM_WORKER_TOKEN', '').strip()

    if not token:
        print('Set PHANTOM_WORKER_TOKEN to the environment token shown when it was created', file=sys.stderr)

        return 2

    asyncio.run(work(args.server, token, args.once))

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
