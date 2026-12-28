"""
Rendering a scorecard for a person to read.

A run produces a `Scorecard`; this turns it into a Markdown report — the
headline score, the detection-and-precision summary, a per-CWE table and a
per-target breakdown with every planted weakness marked found or missed — so a
run's result can be read, committed or pasted into a comparison with another
tool. `render_html` renders the same scorecard as a self-contained, themeable
web page for sharing or attaching to CI. The JSON form travels with both
(`Scorecard.to_json`) for machines.
"""

import html

from app.bench.scoring import Scorecard, TargetScore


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

    if card.by_engine:
        total = sum(item.requests for item in card.by_engine) or 1
        lines += ['', '## Cost by detector', '', '| Detector | Requests | Share |', '| --- | --- | --- |']
        lines += [f'| {item.engine} | {item.requests:,} | {item.requests / total:.0%} |' for item in card.by_engine]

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


# A self-contained stylesheet for the HTML scorecard. The palette roles are the
# data-viz reference instance: fixed status colours (good/warning/critical) that
# never theme, magnitude meters in the sequential blue, and ink/surface tokens
# that swap under a selected dark mode (a media query, not an automatic flip).
# No external font, stylesheet or script, so the page renders the same offline
# and can be committed or attached to a build.
_STYLE = """
:root {
  color-scheme: light;
  --surface: #ffffff;
  --plane: #f9f9f9;
  --ink: #191919;
  --ink-2: #666666;
  --hair: rgba(11, 11, 11, 0.10);
  --grid: #e7e7e7;
  --track: #eef0f2;
  --mark: #257de0;
  --good: #0aac23;
  --warning: #fbb315;
  --critical: #dc3c3d;
  --good-ink: #006c10;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --surface: #191919;
    --plane: #0b0b0b;
    --ink: #efefef;
    --ink-2: #9c9c9c;
    --hair: rgba(255, 255, 255, 0.10);
    --grid: #303030;
    --track: #2a2a2a;
    --mark: #338ced;
    --good-ink: #53c556;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--plane);
  color: var(--ink);
  font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  line-height: 1.5;
  padding: 32px 20px 56px;
}
.wrap { max-width: 860px; margin: 0 auto; }
.eyebrow {
  margin: 0 0 4px;
  font-size: 12px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ink-2);
}
.hero { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; }
.score { font-size: 72px; font-weight: 700; line-height: 1; }
.score .den { font-size: 28px; font-weight: 500; color: var(--ink-2); margin-left: 6px; }
.hero-sub { margin: 10px 0 0; color: var(--ink-2); font-size: 15px; }
.meta { margin: 6px 0 0; color: var(--ink-2); font-size: 13px; font-variant-numeric: tabular-nums; }
.tiles { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin: 28px 0 8px; }
@media (max-width: 560px) { .tiles { grid-template-columns: 1fr; } }
.tile {
  background: var(--surface);
  border: 1px solid var(--hair);
  border-radius: 12px;
  padding: 18px 20px;
}
.tile .label { font-size: 13px; color: var(--ink-2); margin: 0; }
.tile .value { font-size: 34px; font-weight: 700; margin: 2px 0 0; }
.tile .note { font-size: 13px; color: var(--ink-2); margin: 2px 0 12px; }
.meter { height: 8px; border-radius: 4px; background: var(--track); overflow: hidden; }
.meter > span { display: block; height: 100%; border-radius: 4px; background: var(--mark); }
h2 {
  font-size: 15px;
  margin: 36px 0 12px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--grid);
}
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--grid); }
th { font-weight: 600; color: var(--ink-2); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; width: 88px; }
.ratio { display: flex; align-items: center; gap: 10px; }
.ratio .bar { flex: 1; height: 6px; border-radius: 3px; background: var(--track); overflow: hidden; }
.ratio .bar > span { display: block; height: 100%; border-radius: 3px; }
.fill-good > span, .fill-good { background: var(--good); }
.fill-warning > span { background: var(--warning); }
.fill-critical > span { background: var(--critical); }
.cards { display: grid; gap: 14px; }
.card {
  background: var(--surface);
  border: 1px solid var(--hair);
  border-radius: 12px;
  padding: 16px 18px;
}
.card-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.card-title { font-weight: 600; font-size: 15px; }
.card-title .slug { color: var(--ink-2); font-weight: 400; font-size: 13px; }
.card-meta { color: var(--ink-2); font-size: 12px; font-variant-numeric: tabular-nums; }
.badge {
  font-size: 12px;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 999px;
  font-variant-numeric: tabular-nums;
  border: 1px solid var(--hair);
}
.badge.fill-good { color: #fff; border-color: transparent; }
.badge.fill-warning { color: #0b0b0b; border-color: transparent; }
.badge.fill-critical { background: var(--critical); color: #fff; border-color: transparent; }
ul.outcomes { list-style: none; margin: 12px 0 0; padding: 0; }
ul.outcomes li { display: flex; align-items: baseline; gap: 9px; padding: 3px 0; font-size: 14px; }
.glyph { font-weight: 700; width: 1em; flex: none; }
.glyph.good { color: var(--good-ink); }
.glyph.bad { color: var(--critical); }
.sev { color: var(--ink-2); font-size: 12px; text-transform: uppercase; letter-spacing: 0.03em; margin-left: auto; }
.note-line { font-size: 13px; color: var(--ink-2); margin: 10px 0 0; display: flex; align-items: baseline; gap: 8px; }
.dot { width: 8px; height: 8px; border-radius: 50%; flex: none; transform: translateY(1px); }
.dot.warning { background: var(--warning); }
.dot.critical { background: var(--critical); }
footer { margin-top: 36px; color: var(--ink-2); font-size: 12px; }
"""


def _status(detected: int, planted: int) -> str:
    """The status role for a detected-of-planted count: good, warning or critical."""

    if planted and detected >= planted:
        return 'good'

    return 'warning' if detected else 'critical'


def _pct_width(value: float) -> str:
    return f'{max(0.0, min(1.0, value)) * 100:.1f}%'


def _tile(label: str, value: str, note: str, fraction: float) -> str:
    return (
        '<div class="tile">'
        f'<p class="label">{html.escape(label)}</p>'
        f'<p class="value">{html.escape(value)}</p>'
        f'<p class="note">{html.escape(note)}</p>'
        f'<div class="meter" aria-hidden="true"><span style="width: {_pct_width(fraction)}"></span></div>'
        '</div>'
    )


def _cwe_row(cwe: str, detected: int, planted: int) -> str:
    status = _status(detected, planted)
    fraction = detected / planted if planted else 0.0

    return (
        '<tr>'
        f'<td>{html.escape(cwe)}</td>'
        f'<td><div class="ratio"><div class="bar fill-{status}" aria-hidden="true">'
        f'<span style="width: {_pct_width(fraction)}"></span></div></div></td>'
        f'<td class="num">{detected} / {planted}</td>'
        '</tr>'
    )


def _engine_row(engine: str, requests: int, most: int) -> str:
    fraction = requests / most if most else 0.0

    return (
        '<tr>'
        f'<td>{html.escape(engine)}</td>'
        f'<td><div class="ratio"><div class="bar" aria-hidden="true">'
        f'<span style="width: {_pct_width(fraction)}; background: var(--mark)"></span></div></div></td>'
        f'<td class="num">{requests:,}</td>'
        '</tr>'
    )


def _cost_section(card: Scorecard) -> str:
    if not card.by_engine:
        return ''

    most = max((item.requests for item in card.by_engine), default=0)
    rows = ''.join(_engine_row(item.engine, item.requests, most) for item in card.by_engine)

    return (
        '<section><h2>Cost by detector (requests)</h2>'
        '<table><thead><tr><th>Detector</th><th>Share</th><th class="num">Requests</th></tr></thead>'
        f'<tbody>{rows}</tbody></table></section>\n'
    )


def _card(target: TargetScore) -> str:
    status = _status(target.detected, target.planted)
    rows = []

    for outcome in target.outcomes:
        glyph = '<span class="glyph good">\u2713</span>' if outcome.detected else '<span class="glyph bad">\u2717</span>'
        rows.append(
            f'<li>{glyph}<span>{html.escape(outcome.cwe)} &mdash; {html.escape(outcome.title)}</span>'
            f'<span class="sev">{html.escape(outcome.severity)}</span></li>'
        )

    notes = []

    if target.false_positives:
        count = len(target.false_positives)
        notes.append(
            f'<p class="note-line"><span class="dot critical"></span>'
            f'{count} false positive(s) on the hardened twin</p>'
        )

    if target.unexpected:
        found = ', '.join(html.escape(cwe) for cwe in target.unexpected)
        notes.append(
            f'<p class="note-line"><span class="dot warning"></span>'
            f'also found, not planted: {found}</p>'
        )

    return (
        '<div class="card">'
        '<div class="card-head">'
        f'<div class="card-title">{html.escape(target.title)} <span class="slug">{html.escape(target.name)}</span></div>'
        f'<span class="badge fill-{status}">{target.detected} / {target.planted}</span>'
        '</div>'
        f'<p class="card-meta">{target.requests:,} requests &middot; {target.seconds:.1f}s</p>'
        f'<ul class="outcomes">{"".join(rows)}</ul>'
        f'{"".join(notes)}'
        '</div>'
    )


def render_html(card: Scorecard) -> str:
    """
    A self-contained HTML scorecard: the headline score, detection and
    precision tiles, a per-CWE table and a per-target breakdown. No external
    resource and no script, so it renders the same offline and is safe to
    commit or attach to a build. Status is always paired with a glyph and a
    count, never carried by colour alone, and a selected dark mode follows the
    reader's system preference.
    """

    meta = f'{card.requests:,} requests &middot; {card.seconds:.1f}s'

    if card.generated_at:
        meta += f' &middot; run at {html.escape(card.generated_at)}'

    tiles = (
        _tile('Detection (recall)', f'{card.recall:.0%}', f'{card.detected} of {card.planted} planted weaknesses found', card.recall)
        + _tile('Precision', f'{card.precision:.0%}', f'{card.false_positives} false positive(s) on the hardened twins', card.precision)
    )

    cwe_rows = ''.join(_cwe_row(item.cwe, item.detected, item.planted) for item in card.by_cwe)
    cards = ''.join(_card(target) for target in card.targets)

    return (
        '<!DOCTYPE html>\n'
        '<html lang="en">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<title>Phantom detection benchmark</title>\n'
        f'<style>{_STYLE}</style>\n'
        '</head>\n<body>\n'
        '<main class="wrap">\n'
        '<header>'
        '<p class="eyebrow">Phantom detection benchmark</p>'
        f'<div class="hero"><div class="score">{card.score}<span class="den">/ 100</span></div></div>'
        f'<p class="hero-sub">The F1 of detection and precision across {len(card.targets)} targets.</p>'
        f'<p class="meta">{meta}</p>'
        '</header>\n'
        f'<section class="tiles">{tiles}</section>\n'
        '<section><h2>Detection by weakness class (CWE)</h2>'
        '<table><thead><tr><th>CWE</th><th>Detected</th><th class="num">Count</th></tr></thead>'
        f'<tbody>{cwe_rows}</tbody></table></section>\n'
        f'{_cost_section(card)}'
        '<section><h2>Targets</h2>'
        f'<div class="cards">{cards}</div></section>\n'
        '<footer>Native, model-free scan pipeline against loopback targets with weaknesses known in advance. '
        'Reproducible: the same suite exercises the same detectors the same way every run.</footer>\n'
        '</main>\n</body>\n</html>\n'
    )
