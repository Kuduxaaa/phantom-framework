"""
Measure whether a research brief holds what the scan knows about the
address under test, without a model.

Run from the backend directory:

    python -m scripts.bench_briefs                  print the result
    python -m scripts.bench_briefs --json out.json  write it as JSON too

See `app.bench.briefing` for what is measured.
"""

import argparse
import asyncio
import json
import sys

from pathlib import Path
from typing import List

from app.bench.briefing import overview, render, run_briefs


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description='Measure what a research brief tells about the address under test.')
    parser.add_argument('--json', dest='json_out', metavar='PATH', help='write the result as JSON')
    args = parser.parse_args(argv)
    card = asyncio.run(run_briefs())

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(card.to_json(), indent=2), encoding='utf-8')

    inputs, forms, routes = asyncio.run(overview())
    print(render(card))
    print(f'\nOn a crowded site the first brief names {inputs} of {routes} routes with inputs and {forms} of {routes} with forms.')

    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
