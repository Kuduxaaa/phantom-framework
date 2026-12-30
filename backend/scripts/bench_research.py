"""
Run one whole research scan against the known application, with a model that
answers over loopback, and write down what it found and what it cost.

Run from the backend directory:

    python -m scripts.bench_research --out result.json [--port N]

Three readers then answer: `GET /researcher/round`, `GET /first/round` and
`GET /second/round` give the round that waits, `POST .../round/N` answers it.
The database, keys and files are thrown away with the folder they are in; no
setting of an installed Phantom is read or changed. One run shows whether the
stage works from end to end. It is not a rate.
"""

import argparse
import asyncio
import json
import os
import shutil
import socket
import sys
import tempfile
import time

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlsplit


LIMITS = {'max_requests': 200, 'max_minutes': 120, 'max_tokens': 2_000_000}

ENGINES = ['crawler', 'reflection', 'research']


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))

        return sock.getsockname()[1]


def observe(relay: Any, port: int) -> Dict[str, Any]:
    """
    Count what the second look and the rival requests cost, note what each
    look decided, and keep every request on the application's port.
    """

    from app.runtime.research.sender import Refused, Sender
    from app.runtime.research.work import Work

    seen: Dict[str, Any] = {'requests': Counter(), 'looks': defaultdict(list), 'refused_ports': [], 'sent': 0}
    looked, rivals, check = Work.looked, Sender._rivals, Sender.check

    async def looked_seen(work: Any, row: Any, *args: Any) -> Any:
        relay.look = len(seen['looks'][row.id]) + 1
        before = work.sender.sent
        role, failure = await looked(work, row, *args)
        seen['requests'][f'look {relay.look}'] += work.sender.sent - before
        seen['looks'][row.id].append({'verdict': role.verdict.verdict, 'reason': role.verdict.reason} if role.verdict is not None else {'verdict': None, 'reason': failure})

        return role, failure

    async def rivals_seen(sender: Any, *args: Any) -> Any:
        before = sender.sent
        tried = await rivals(sender, *args)
        seen['requests']['rivals'] += sender.sent - before

        return tried

    async def check_port(sender: Any, request: Any) -> str:
        if urlsplit(request.url).port != port:
            seen['refused_ports'].append(request.url)
            raise Refused(f'Only port {port} belongs to this application')

        return await check(sender, request)

    Work.looked, Sender._rivals, Sender.check = looked_seen, rivals_seen, check_port

    return seen


def carry(out: Path, listen: int, folder: Path) -> int:
    from fastapi.testclient import TestClient
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    import app.models  # noqa: F401

    from app.bench.research_run import HOST, Relay, site
    from app.bench.serving import serving
    from app.config import Settings
    from app.database import Base, build_engine
    from app.main import create_app
    from aiohttp import web

    settings = Settings(
        DATABASE_URL=f'sqlite+aiosqlite:///{(folder / "run.db").as_posix()}', PROXY_PORT=free_port(), PROXY_CA_DIR=folder / 'ca', CONFIG_KEY_FILE=folder / 'config.key',
        FILES_DIR=folder / 'files', PLUGINS_DIR=folder / 'plugins', INTEL_DIR=folder / 'intel', BROWSER_DIR=folder / 'browser',
    )

    async def schema() -> None:
        engine = build_engine(settings.DATABASE_URL)

        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

        await engine.dispose()

    asyncio.run(schema())
    factory = async_sessionmaker(build_engine(settings.DATABASE_URL), class_=AsyncSession, expire_on_commit=False)
    relay = Relay()

    def ask(response: Any) -> Any:
        if response.status_code >= 300:
            raise SystemExit(f'{response.request.method} {response.request.url.path}: {response.status_code} {response.text}')

        return response.json()

    async def listening() -> Any:
        runner = web.AppRunner(relay.application())
        await runner.setup()
        await web.TCPSite(runner, '127.0.0.1', listen).start()

        return runner

    with serving('research', 'mixed', site(), host=HOST) as served, TestClient(create_app(settings, factory)) as client:
        seen = observe(relay, served.port)
        runner = client.portal.call(listening)
        client.app.state.container.providers.state.adapter_factory = lambda _kind, _config: relay
        provider = ask(client.post('/api/v1/connections/providers', json={
            'kind': 'ollama', 'display_name': 'Relay', 'base_url': 'http://127.0.0.1:9/v1', 'mode': 'local', 'local_confirmed': True, 'model': 'relay', 'context_limit': 200_000, 'max_output_tokens': 8_000,
        }))
        ask(client.put(f'/api/v1/connections/providers/{provider["id"]}/grants', json={'preset': 'full_access'}))
        ask(client.put('/api/v1/scan-research-model', json={'provider_id': provider['id'], 'confirm_sharing': True}))
        target = ask(client.post('/api/v1/targets', json={'identifier': HOST}))
        started = time.monotonic()
        scan = ask(client.post('/api/v1/scans', json={'target_id': target['id'], 'url': f'{served.url}/', 'config': {
            'engines': ENGINES, 'crawl': {'depth': 2, 'max_pages': 30}, 'access': {'enabled': False}, 'http': {'timeout': 10}, 'research': LIMITS,
        }}))
        print(f'Scan of {served.url}; readers at http://127.0.0.1:{listen}/', flush=True)

        while (scan := ask(client.get(f'/api/v1/scans/{scan["id"]}')))['status'] not in ('completed', 'failed', 'cancelled'):
            time.sleep(2)

        relay.finished = True
        listed = ask(client.get('/api/v1/findings'))
        result = {
            'limits': LIMITS, 'engines': ENGINES, 'seconds': round(time.monotonic() - started), 'status': scan['status'], 'error': scan['error_message'], 'summary': scan['result_summary'],
            'research': ask(client.get(f'/api/v1/scans/{scan["id"]}/research')),
            'findings': [ask(client.get(f'/api/v1/findings/{found["id"]}')) for found in (listed if isinstance(listed, list) else listed['items'])],
            'requests': dict(seen['requests']), 'looks': seen['looks'], 'refused_ports': seen['refused_ports'],
            'tokens_estimated': dict(relay.tokens), 'rounds': dict(relay.rounds), 'application_saw': served.requests,
        }
        out.write_text(json.dumps(result, indent=1, default=str), encoding='utf-8')
        print(f'{scan["status"]}: written to {out}', flush=True)
        time.sleep(40)
        client.portal.call(runner.cleanup)

    return 0


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description='One whole research scan against the known application.')
    parser.add_argument('--out', required=True, type=Path, metavar='PATH')
    parser.add_argument('--port', type=int, default=48200, help='where the readers fetch their rounds')
    args = parser.parse_args(argv)
    folder = Path(tempfile.mkdtemp(prefix='phantom-research-'))
    templates = Path(__file__).resolve().parents[1] / 'templates'
    shutil.copytree(templates, folder / 'templates', ignore=shutil.ignore_patterns('community'))
    os.environ['TEMPLATES_DIR'] = str(folder / 'templates')

    try:
        return carry(args.out.resolve(), args.port, folder)

    finally:
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
