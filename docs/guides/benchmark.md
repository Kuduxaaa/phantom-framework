# Detection benchmark

Phantom ships a reproducible benchmark for its own vulnerability detection.
It stands a set of small web applications up on loopback, each with
weaknesses known in advance, runs Phantom's native scan pipeline against
every one and its hardened twin, and scores what the detectors found against
that ground truth. No model, no network and no database are involved, so the
numbers are reproducible: the same suite exercises the same detectors the same
way every time.

The benchmark answers the question a security tool has to answer honestly —
*how much does it find, and how much does it get wrong* — with a number you
can watch across changes and compare with another tool.

## Running it

From the `backend` directory:

```
python -m scripts.bench               # run the whole suite, print the report
python -m scripts.bench --list        # list the targets and their ground truth
python -m scripts.bench --only sql-catalogue,reflected-echo
python -m scripts.bench --json out.json --markdown report.md
python -m scripts.bench --html report.html   # a self-contained web page
python -m scripts.bench --baseline old.json  # report what changed since an earlier run
python -m scripts.bench --quiet       # just the one-line summary
python -m scripts.bench --fail-under 90   # exit non-zero below a score
python -m scripts.bench --baseline old.json --fail-on-regression   # exit non-zero if the score dropped
```

## Tracking progress

A single score says how good the detectors are now; a push to lead a benchmark
runs on whether they are getting better. Save a run's JSON (`--json old.json`),
and a later run with `--baseline old.json` reports the change: the headline score
and request budget, which weakness classes started or stopped being detected
(improvements and regressions, listed separately), and which detectors moved
their share of the traffic. In code, `app.bench.compare(baseline_json,
current_json)` returns the structured difference and
`app.bench.render_comparison_markdown(...)` renders it. For CI,
`--fail-on-regression` exits non-zero when the score drops against the baseline.

The same run is available in code through `app.bench.run_suite()`, which
returns a `Scorecard`; `app.bench.render_markdown(card)` renders the Markdown
report, `app.bench.render_html(card)` a self-contained web page (no external
font, stylesheet or script, with a selected dark mode, so it renders the same
offline and can be committed or attached to a build), and `card.to_json()` the
machine form.

## How it is scored

Each target is served in two modes by one handler:

- **vulnerable** behaves like a careless application and exhibits every planted
  weakness. It is the detection oracle: a planted weakness the detectors find
  here is a true positive, one they miss is a false negative.
- **hardened** serves the same routes the careful way and exhibits none. It is
  the false-positive oracle: anything a detector reports here is a false
  positive, because there is nothing to find.

A finding is credited to a planted weakness when they share a CWE; when a
target plants two weaknesses of one CWE, the address tells them apart, so one
finding is never credited to two. A finding on the vulnerable target whose CWE
was not planted — the verbose error a SQL-injection route also leaks, say — is
reported as *unexpected* and never counted against precision; only findings on
the hardened twin are.

The headline **score** is the F1 of detection (recall) and precision, from 0 to
100. The report also breaks detection down by weakness class and by target, and
reports the traffic a run cost, so a regression shows in the right place:

- a detector that stops finding a planted weakness drops **recall**;
- a detector that fires on a hardened twin drops **precision**.

Traffic is attributed per detector, not only in total. The engines run in
sequence, so the requests made during each engine's run are that engine's alone;
the report's **Cost by detector** table shows where the request budget goes (the
signature stage, which probes many well-known paths, dominates it, while the
behavioural detectors are cheap). The per-detector counts sum to the run's total,
so the attribution is exact, and a detector that suddenly starts fuzzing far more
than before shows up against its own name.

## The targets

`python -m scripts.bench --list` prints the current suite and the exact
weakness planted in each target. The suite covers the active, high-value
classes an autonomous web pentester has to find — reflected XSS, error-based
SQL injection, path traversal, open redirect, server-side template injection,
OS command injection, server-side request forgery, XPath injection, PHP code
injection and XML external-entity (XXE) processing — alongside readable secrets
and missing browser-hardening headers. The targets are faithful emulations
written against the detectors' own proof criteria, so a detectable weakness is
genuinely detected and a true gap shows as a genuine miss, never as a target too
weak to exercise the detector. Classes that share a reading are kept apart on
purpose: the XPath route draws a parser error that carries no SQL wording, and
the PHP calculator evaluates an expression only when it is written as code and
not as a bare template expression, so no two detectors can claim one route's
behaviour. The suite's quality bar is held in the test suite
(`tests/test_bench_suite.py`), so a change that lowers detection or introduces a
false positive fails CI.

A few weaknesses are not reachable from a link — a readable secret at a
well-known path, or an XML API that a crawl of a static site never discovers. A
target declares these the way a real scan would have obtained them: exposure
paths are probed by the signature stage on its own, and an XML request is
seeded into the scan context's `xml_points` (a `BenchTarget.seeds` entry) the
way an intercepting proxy would have supplied it, so the XXE detector has a
request to resend.

## Scope and limitations

- The benchmark measures the **native, model-free pipeline** — the crawler, the
  behavioural detectors and the signature stage. The model-driven research
  stage (the autonomous pentester) is not scored here, because it is not
  reproducible without a connected model; measuring it is tracked separately.
- The targets are deliberately small and self-contained. They bound and
  exercise the detectors; they are not a stand-in for a real application's
  breadth. Growing the suite — more classes, deeper applications, authenticated
  flows — is the way to raise the bar, not loosening the scoring.
- Every target binds to `127.0.0.1` only and serves no real data.

## The proof benchmark

The detection benchmark says nothing about [scan research](./scan-research.md),
where a model claims something and hands in a proof. Whether that proof holds
is decided without a model, so that decision can be measured:

```bash
python -m scripts.bench_proofs                   # every case
python -m scripts.bench_proofs --only cold-cache # one case
python -m scripts.bench_proofs --json out.json   # the numbers as JSON
```

Each case is a small loopback application, a claim about it, whether the
claim is true, and a proof. The result counts true claims that were turned
away and false ones that were confirmed, with and without a caveat.

It does not measure how often a model hands in such proofs, or what the
second look makes of them. The false claims are chosen to be hard, so a
false-positive rate here is not the rate of a scan. The results so far, and
how the cases were written, are in the
[research journal](../reports/research-evolution.md).

## The second-look benchmark

What an answer means is left to the second look, and that takes a reviewer.
This serves the same claims over HTTP on the loopback interface, each with
the brief and the functions a check turn has:

```bash
python -m scripts.bench_second_look --out result.json
```

Point a reviewer, a model or a person, at the address it prints. Neither the
truth nor a case's name is ever sent. The result says as much about the
reviewer as about the brief, so compare only runs with the same kind of
reviewer.

## The briefing benchmark

Each research turn knows only what its brief tells. This builds briefs for
made-up applications and counts what belongs to the address and is missing,
what is there and does not belong, and lists that wrongly say "none":

```bash
python -m scripts.bench_briefs
```
