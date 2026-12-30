"""
Measure how well research tells true claims from false ones, without a model.

Run from the backend directory:

    python -m scripts.bench_proofs                  run every case, print the result
    python -m scripts.bench_proofs --only a,b       run only the named cases
    python -m scripts.bench_proofs --json out.json  write the result as JSON too

See `app.bench.proofing` for what is measured and what is not.
"""

import argparse
import importlib
import json
import sys

from pathlib import Path
from typing import List

from app.bench.proofing import render, run_proofs


SETS = ('proof_cases', 'proof_cases_independent', 'proof_cases_second', 'proof_cases_third', 'proof_cases_fourth', 'proof_cases_fifth')


def main(argv: List[str]) -> int:
    getattr(sys.stdout, 'reconfigure', lambda **_: None)(encoding='utf-8', errors='replace')

    parser = argparse.ArgumentParser(description='Measure the gate between a claim and a confirmed finding.')
    parser.add_argument('--only', default='', help='comma-separated case names')
    parser.add_argument('--set', dest='sets', action='append', metavar='MODULE', help=f'case module under app.bench (default: {", ".join(SETS)})')
    parser.add_argument('--json', dest='json_out', metavar='PATH', help='write the result as JSON')
    args = parser.parse_args(argv)
    cases = [case for name in args.sets or SETS for case in importlib.import_module(f'app.bench.{name}').CASES]
    names = {name.strip() for name in args.only.split(',') if name.strip()}
    unknown = names - {case.name for case in cases}

    if unknown:
        raise SystemExit(f'Unknown case(s): {", ".join(sorted(unknown))}')

    card = run_proofs([case for case in cases if not names or case.name in names])

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(card.to_json(), indent=2), encoding='utf-8')

    print(render(card))

    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
