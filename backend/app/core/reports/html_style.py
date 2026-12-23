"""
The stylesheet of the printable report page.

Plain CSS with no external fonts or images, so the page renders the same
offline and in the browser's print dialog (the interface's PDF export).
The accent colour is the report's branding, validated as `#rrggbb`
before it reaches here. Each finding starts on a new printed page; the
branding footer repeats at the bottom of every printed page.
"""

import re


HEX_COLOR = re.compile(r'^#[0-9a-fA-F]{6}$')

DEFAULT_ACCENT = '#16161a'

BASE = """
:root { --accent: ACCENT; --ink: #16161a; --text: #33343a; --muted: #6b6d76; --rule: #e6e6ea; --wash: #f7f7f8; }
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; scroll-behavior: smooth; scrollbar-width: thin; scrollbar-color: #cfcfd6 transparent; }
body { margin: 0; color: var(--text); background: #ffffff; font: 15px/1.65 "Geist", "Inter", "Segoe UI", system-ui, -apple-system, sans-serif; -webkit-font-smoothing: antialiased; }
main { max-width: 780px; margin: 0 auto; padding: 64px 40px 80px; }
h1, h2, h3, h4, strong, th { color: var(--ink); }
.cover { padding-bottom: 32px; }
.cover .org { display: flex; align-items: center; justify-content: space-between; margin: 0 0 40px; font-size: 14px; font-weight: 600; color: var(--ink); }
.cover .state { margin-left: auto; padding: 2px 10px; border: 1px solid var(--rule); border-radius: 999px; font-size: 12px; font-weight: 500; color: var(--muted); }
.cover h1 { margin: 0; padding-top: 20px; font-size: 38px; font-weight: 600; letter-spacing: -.03em; line-height: 1.12; text-wrap: balance; }
.cover h1::before { content: ""; display: block; width: 36px; height: 4px; margin-bottom: 20px; border-radius: 2px; background: var(--accent); }
.details { display: flex; flex-wrap: wrap; gap: 16px 40px; margin: 28px 0 0; }
.details dt { font-size: 12px; color: var(--muted); }
.details dd { margin: 2px 0 0; font-size: 14px; font-weight: 500; color: var(--ink); overflow-wrap: anywhere; }
.contents { padding: 24px 0 8px; border-top: 1px solid var(--rule); }
.contents h2 { margin: 0 0 8px; font-size: 13px; font-weight: 500; letter-spacing: 0; color: var(--muted); }
.contents ol { margin: 0; padding: 0; list-style: none; }
.contents li { margin: 0; }
.contents a { display: flex; align-items: center; gap: 12px; padding: 5px 0; color: var(--ink); text-decoration: none; }
.contents a:hover em { text-decoration: underline; text-underline-offset: 3px; }
.contents em { flex: 1; font-style: normal; }
.contents .is-finding { padding-left: 20px; }
.contents .is-finding a { font-size: 14px; color: var(--text); }
.contents span:not(.badge) { width: 36px; font-size: 13px; font-variant-numeric: tabular-nums; color: var(--muted); }
h2 { margin: 56px 0 14px; font-size: 24px; font-weight: 600; letter-spacing: -.02em; line-height: 1.25; }
h3 { margin: 0; font-size: 21px; font-weight: 600; letter-spacing: -.015em; line-height: 1.3; }
h4 { margin: 28px 0 8px; font-size: 15px; font-weight: 600; }
p { margin: 0 0 14px; }
ul, ol { margin: 0 0 14px; padding-left: 22px; }
li { margin: 4px 0; }
li::marker { color: var(--muted); }
a { color: var(--ink); text-decoration-color: #b9bac2; text-underline-offset: 3px; }
code { padding: 1px 5px; border-radius: 5px; background: var(--wash); font: 13px/1.5 "Geist Mono", ui-monospace, "Cascadia Mono", Consolas, monospace; color: var(--ink); overflow-wrap: anywhere; }
pre { margin: 0 0 18px; padding: 14px 16px; border: 1px solid var(--rule); border-radius: 10px; background: var(--wash); overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
pre code { padding: 0; background: none; font-size: 12.5px; line-height: 1.6; }
.exchange { margin: 0 0 6px; font-size: 12.5px; font-weight: 500; color: var(--muted); }
blockquote { margin: 0 0 14px; padding: 2px 0 2px 16px; border-left: 2px solid var(--rule); color: var(--muted); }
blockquote > :last-child { margin-bottom: 0; }
hr { height: 1px; margin: 32px 0; border: 0; background: var(--rule); }
table { width: 100%; margin: 8px 0 20px; border-collapse: collapse; font-size: 14px; line-height: 1.5; }
th, td { padding: 10px 16px 10px 0; border-bottom: 1px solid var(--rule); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { padding-block: 6px; white-space: nowrap; font-size: 12.5px; font-weight: 500; color: var(--muted); }
th:first-child, td:first-child { white-space: nowrap; }
td:first-child { color: var(--muted); }
td:nth-child(2) { min-width: 180px; color: var(--ink); }
.task { font-size: 16px; }
li.task-item { list-style: none; }
.badge { display: inline-block; font-size: 13px; font-weight: 500; white-space: nowrap; color: var(--ink); }
.badge::before { content: ""; display: inline-block; margin-right: 7px; width: 8px; height: 8px; border-radius: 50%; background: var(--level); }
.is-critical { --level: #b3261e; }
.is-high { --level: #e0533d; }
.is-medium { --level: #dd9a26; }
.is-low { --level: #4a90c2; }
.is-info { --level: #9a9ca6; }
.tally { margin: 4px 0 24px; }
.tally .bar { display: flex; gap: 3px; height: 8px; }
.tally .bar i { flex: 1 1 0; border-radius: 4px; background: var(--level); }
.tally .numbers { display: flex; flex-wrap: wrap; gap: 8px 36px; margin-top: 14px; }
.tally b { margin-right: 8px; font-size: 24px; font-weight: 600; letter-spacing: -.02em; font-variant-numeric: tabular-nums; color: var(--ink); }
.tally span { font-size: 14px; color: var(--muted); }
.kind-finding { padding-top: 28px; border-top: 1px solid var(--rule); }
.kind-finding + .kind-finding { margin-top: 44px; }
.finding-head { margin-bottom: 24px; }
.finding-head p { display: flex; align-items: center; gap: 14px; margin: 0 0 8px; }
.finding-head .ref { font-size: 13px; font-variant-numeric: tabular-nums; color: var(--muted); }
.finding-head .details { margin-top: 16px; }
.finding-head .details code { padding: 0; background: none; }
.page-footer { max-width: 780px; margin: 0 auto; padding: 16px 40px 32px; font-size: 12px; color: var(--muted); }
@media (max-width: 600px) {
  main { padding: 32px 20px 56px; }
  .cover h1 { font-size: 28px; }
  .cover .org { margin-bottom: 20px; }
  .contents .is-finding { padding-left: 0; }
  table { display: block; overflow-x: auto; }
}
@page { size: A4; margin: 20mm 18mm 22mm; }
@media print {
  body { font-size: 10.5pt; }
  main { max-width: none; padding: 0; }
  .cover { padding-top: 30mm; }
  .contents { border-top: 0; }
  .section { padding-top: 0; }
  .kind-finding { break-before: page; }
  .kind-finding { border-top: 0; }
  .findings-heading { display: none; }
  h2, h3, h4, .exchange, .finding-head { break-after: avoid; }
  tr, pre, blockquote, .tally { break-inside: avoid; }
  .page-footer { position: fixed; bottom: 0; left: 0; right: 0; padding: 4px 0; max-width: none; background: #ffffff; }
}
"""


def stylesheet(accent: str) -> str:
    """
    The page CSS with the branding accent colour.

    Args:
        accent: `#rrggbb`; anything else falls back to the default.

    Returns:
        CSS text.
    """

    color = accent if isinstance(accent, str) and HEX_COLOR.match(accent) else DEFAULT_ACCENT

    return BASE.replace('ACCENT', color)
