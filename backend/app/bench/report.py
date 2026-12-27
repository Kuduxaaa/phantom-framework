"""
Rendering a scorecard for a person to read.

A run produces a `Scorecard`; this turns it into a Markdown report — the
headline score, the detection-and-precision summary, a per-CWE table and a
per-target breakdown with every planted weakness marked found or missed — so a
run's result can be read, committed or pasted into a comparison with another
tool. The JSON form travels with it (`Scorecard.to_json`) for machines.
"""

from app.bench.scoring import Scorecard


def _bar(value: float, width: int = 20) -> str:
    filled = round(value * width)

    return '█' * filled + '░' * (width - filled)


def render_markdown(card: Scorecard) -> str:
    """
    A Markdown report of a scorecard.
    """

    lines = [
        '# Phantom detection benchmark',
        '',
        f'**Score {card.score} / 100** — the F1 of detection and precision across {len(card.targets)} targets.',
        '',
        f'- Detection (recall): **{card.recall:.0%}** — {card.detected} of {card.planted} planted weaknesses found  `{_bar(card.recall)}`',
        f'- Precision: **{card.precision:.0%}** — {card.false_positives} false positive(s) on the hardened twins',
        f'- Cost: {card.requests:,} requests, {card.seconds:.1f}s',
    ]

    if card.generated_at:
        lines.append(f'- Run at: {card.generated_at}')

    lines += ['', '## Detection by weakness class (CWE)', '', '| CWE | Detected | Planted |', '| --- | --- | --- |']
    lines += [f'| {item.cwe} | {item.detected} | {item.planted} |' for item in card.by_cwe]

    lines += ['', '## Targets', '']

    for target in card.targets:
        flag = '' if not target.false_positives else f' · ⚠ {len(target.false_positives)} false positive(s)'
        lines.append(f'### {target.title} (`{target.name}`) — {target.detected}/{target.planted}{flag}')
        lines.append('')

        for outcome in target.outcomes:
            mark = '✓' if outcome.detected else '✗'
            lines.append(f'- {mark} {outcome.cwe} — {outcome.title} ({outcome.severity})')

        if target.unexpected:
            lines.append(f'- _also found (not planted): {", ".join(target.unexpected)}_')

        lines.append('')

    return '\n'.join(lines).rstrip() + '\n'
