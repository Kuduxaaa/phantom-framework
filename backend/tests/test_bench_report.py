"""
The report renderers turn a scorecard into something a person reads. These
tests build a scorecard from synthetic scores — no live run — so they are fast
and deterministic, and check that the HTML report is a complete, self-contained
page that states every result, pairs status with a glyph (never colour alone)
and escapes the content it is given.
"""

from app.bench.report import render_html, render_markdown
from app.bench.scoring import FalsePositive, Outcome, TargetScore, build_scorecard


def _card():
    clean = TargetScore(
        name            = 'reflected-echo',
        title           = 'Reflected echo service',
        outcomes        = (Outcome(cwe='CWE-79', title='Reflected XSS', path='/search', severity='medium', detected=True),),
        false_positives = (),
        unexpected      = (),
        requests        = 120,
        seconds         = 1.4,
        engine_requests = {'crawler': 80, 'reflection': 40},
    )
    mixed = TargetScore(
        # A title with markup, to prove the renderer escapes what it is given.
        name            = 'tricky <lab>',
        title           = 'A & B <script>',
        outcomes        = (
            Outcome(cwe='CWE-89', title='SQL injection', path='/product', severity='high', detected=True),
            Outcome(cwe='CWE-22', title='Path traversal', path='/download', severity='high', detected=False),
        ),
        false_positives = (FalsePositive(cwe='CWE-693', path='/x'),),
        unexpected      = ('CWE-209',),
        requests        = 300,
        seconds         = 2.6,
        engine_requests = {'crawler': 100, 'injection': 200},
    )

    return build_scorecard([clean, mixed], generated_at='2026-12-27T00:00:00+00:00')


def test_html_is_a_complete_self_contained_page():
    out = render_html(_card())

    assert out.startswith('<!DOCTYPE html>')
    assert '<html lang="en">' in out and out.rstrip().endswith('</html>')
    # Self-contained: a style block and no external resource or script.
    assert '<style>' in out
    assert 'http://' not in out and 'https://' not in out
    assert '<script' not in out


def test_html_states_every_result():
    card = _card()
    out = render_html(card)

    assert f'{card.score}' in out                 # the headline score
    assert 'CWE-79' in out and 'CWE-89' in out and 'CWE-22' in out
    assert 'CWE-209' in out                        # the unexpected finding is surfaced
    assert '1 false positive(s)' in out            # the hardened-twin false positive is surfaced
    assert '\u2713' in out and '\u2717' in out     # a detected glyph and a missed glyph both appear


def test_html_pairs_status_colour_with_a_glyph_or_count():
    out = render_html(_card())

    # Status is carried by a class plus a glyph/count, never colour alone.
    assert 'glyph good' in out and 'glyph bad' in out
    assert 'fill-good' in out and 'fill-critical' in out


def test_html_escapes_content_it_is_given():
    out = render_html(_card())

    assert 'A &amp; B &lt;script&gt;' in out
    assert '<script>' not in out                    # the raw markup never reaches the page
    assert 'tricky &lt;lab&gt;' in out


def test_html_is_deterministic():
    card = _card()

    assert render_html(card) == render_html(card)


def test_markdown_marks_a_missed_weakness():
    out = render_markdown(_card())

    assert '\u2717 CWE-22' in out                   # the missed traversal is marked
    assert '\u2713 CWE-89' in out                   # the detected SQLi is marked
    assert 'also found (not planted): CWE-209' in out


def test_reports_show_the_per_detector_cost():
    card = _card()
    # crawler 180, injection 200, reflection 40 across the two targets.
    markdown = render_markdown(card)
    html_out = render_html(card)

    assert 'Cost by detector' in markdown and 'Cost by detector' in html_out
    for renderer in (markdown, html_out):
        assert 'injection' in renderer and 'crawler' in renderer and 'reflection' in renderer

    # Attribution is aggregated across targets and ordered busiest-first.
    assert [item.engine for item in card.by_engine][:2] == ['injection', 'crawler']
    assert dict((item.engine, item.requests) for item in card.by_engine) == {'injection': 200, 'crawler': 180, 'reflection': 40}
