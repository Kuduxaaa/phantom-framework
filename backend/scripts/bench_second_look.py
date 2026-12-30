"""
Serve claims with a known answer to a reviewer, and score what they decide.

Run from the backend directory:

    python -m scripts.bench_second_look --out result.json [--set MODULE] [--port N]

Point a reviewer at the address it prints (`GET /claims` lists the claims)
and stop it with Ctrl+C. The result is written after every decision. See
`app.bench.second_look` for what is measured and what is not.
"""

import argparse
import asyncio
import importlib
import sys

from pathlib import Path
from typing import List

from aiohttp import web

from app.bench.second_look import Review


async def serve(review: Review, port: int) -> None:
    await review.prepare()
    runner = web.AppRunner(review.application())
    await runner.setup()
    site = web.TCPSite(runner, '127.0.0.1', port)
    await site.start()
    print(f'{len(review.looks)} claims at http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/claims', flush=True)

    try:
        await asyncio.Event().wait()

    finally:
        await runner.cleanup()
        await review.close()


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description='Serve claims with a known answer to a reviewer.')
    parser.add_argument('--set', dest='sets', action='append', metavar='MODULE', help='case module under app.bench (default: proof_cases_third)')
    parser.add_argument('--out', required=True, type=Path, metavar='PATH', help='where the decisions are written')
    parser.add_argument('--port', type=int, default=0)
    args = parser.parse_args(argv)
    cases = [case for name in args.sets or ['proof_cases_third'] for case in importlib.import_module(f'app.bench.{name}').CASES]

    try:
        asyncio.run(serve(Review(cases, args.out), args.port))

    except KeyboardInterrupt:
        pass

    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
