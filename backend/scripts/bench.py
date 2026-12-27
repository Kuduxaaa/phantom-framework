"""
Run Phantom's detection benchmark and print its scorecard.

Run from the backend directory:

    python -m scripts.bench                 run the whole suite, print the report
    python -m scripts.bench --list          list the targets and their ground truth
    python -m scripts.bench --only a,b      run only the named targets
    python -m scripts.bench --json out.json write the scorecard as JSON
    python -m scripts.bench --markdown r.md write the report as Markdown
    python -m scripts.bench --html r.html   write the report as a web page
    python -m scripts.bench --baseline b.json   show what changed since an earlier run
    python -m scripts.bench --quiet         print only the one-line summary

The benchmark stands small vulnerable web targets up on loopback, runs the
native scan pipeline against each and its hardened twin, and scores what the
detectors found against the weaknesses planted in advance. It needs no model,
no network and no database, so the numbers are reproducible: the same suite
exercises the same detectors the same way every time.
"""

import argparse
import json
import sys

from datetime import datetime, timezone
from pathlib import Path
from typing import List

from app.bench.compare import compare, render_comparison_markdown
from app.bench.report import render_html, render_markdown
from app.bench.scoring import Scorecard
from app.bench.suite import run_suite
from app.bench.targets import TARGETS, BenchTarget


def selected(only: str) -> List[BenchTarget]:
    names = [name.strip() for name in only.split(',') if name.strip()]
    chosen = [target for target in TARGETS if target.name in names]
    unknown = sorted(set(names) - {target.name for target in chosen})

    if unknown:
        raise SystemExit(f'Unknown target(s): {", ".join(unknown)}. Known: {", ".join(target.name for target in TARGETS)}')

    return chosen


def list_targets() -> None:
    for target in TARGETS:
        print(f'{target.name}  —  {target.title}')
        print(f'    {target.description}')

        for vuln in target.vulns:
            place = f'{vuln.path}' + (f'?{vuln.parameter}' if vuln.parameter else '')
            print(f'    - {vuln.cwe} {vuln.severity:8} {place}  ({vuln.title})')

        print()


def summary_line(card: Scorecard) -> str:
    return (
        f'Phantom detection benchmark: score {card.score}/100 '
        f'(detection {card.recall:.0%} = {card.detected}/{card.planted}, '
        f'{card.false_positives} false positive(s), {card.requests:,} requests, {card.seconds:.1f}s)'
    )


def main(argv: List[str]) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)

        if reconfigure is not None:
            reconfigure(encoding='utf-8', errors='replace')

    parser = argparse.ArgumentParser(description='Run Phantom\'s detection benchmark.')
    parser.add_argument('--list', action='store_true', help='list the targets and their ground truth, then exit')
    parser.add_argument('--only', default='', help='comma-separated target names to run (default: all)')
    parser.add_argument('--json', dest='json_out', metavar='PATH', help='write the scorecard as JSON')
    parser.add_argument('--markdown', dest='markdown_out', metavar='PATH', help='write the report as Markdown')
    parser.add_argument('--html', dest='html_out', metavar='PATH', help='write the report as a self-contained web page')
    parser.add_argument('--baseline', dest='baseline', metavar='PATH', help='compare against an earlier --json scorecard and report what changed')
    parser.add_argument('--quiet', action='store_true', help='print only the one-line summary')
    parser.add_argument('--fail-under', type=float, default=None, metavar='SCORE', help='exit non-zero if the score is below this')
    parser.add_argument('--fail-on-regression', action='store_true', help='with --baseline, exit non-zero if the score dropped')
    args = parser.parse_args(argv)

    if args.list:
        list_targets()

        return 0

    targets = selected(args.only) if args.only else list(TARGETS)
    card = run_suite(targets, generated_at=datetime.now(timezone.utc).isoformat(timespec='seconds'))

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(card.to_json(), indent=2), encoding='utf-8')

    if args.markdown_out:
        Path(args.markdown_out).write_text(render_markdown(card), encoding='utf-8')

    if args.html_out:
        Path(args.html_out).write_text(render_html(card), encoding='utf-8')

    comparison = None

    if args.baseline:
        baseline = json.loads(Path(args.baseline).read_text(encoding='utf-8'))
        comparison = compare(baseline, card.to_json())

    if args.quiet:
        print(summary_line(card))

        if comparison is not None:
            print(f'Change since baseline: score {comparison.score[0]} -> {comparison.score[1]} ({comparison.score_delta:+}), requests {comparison.requests_delta:+,}')
    else:
        print(render_markdown(card))
        print(summary_line(card))

        if comparison is not None:
            print()
            print(render_comparison_markdown(comparison))

    if args.fail_under is not None and card.score < args.fail_under:
        print(f'Score {card.score} is below the required {args.fail_under}.', file=sys.stderr)

        return 1

    if args.fail_on_regression and comparison is not None and comparison.score_delta < 0:
        print(f'Score regressed by {comparison.score_delta} since the baseline.', file=sys.stderr)

        return 1

    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
