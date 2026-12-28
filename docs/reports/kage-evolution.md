# kage/evolution — change report

Branch: `kage/evolution`. Scope of this branch: a reproducible, model-free
**detection benchmark** for Phantom's own scanners ("Phantom Bench") — the
measurement harness, ten weakness classes across eight targets, a self-contained
HTML scorecard, per-detector cost attribution, and run-over-run comparison. The
work is orthogonal to the scanners, engines, crawler, redaction and
research-engine changes other branches carry: it adds a measurement harness and
its tests, and touches no shared engine or runtime code.

## Why this work

The goal is for Phantom to be measured — and to win — on reproducible
experiments, accuracy, reliability and efficient resource use (the XBOW /
CyberGym / BountyBench yardstick). Those success metrics *are* a benchmark's
output, and Phantom had no scored, model-free harness that answered the one
question a security tool must answer honestly: how much does it find, and how
much does it get wrong. Phantom Bench is that harness.

It is deliberately model-free so it runs in CI and is bit-for-bit
reproducible. The model-driven research stage (the autonomous pentester) is the
piece that competes head-to-head with autonomous AI agents; it is **not** scored
here because it is not reproducible without a connected model. Measuring it is
left as a separate, model-gated track (see "Remaining problems").

## What landed

Commits, all on `kage/evolution`:

1. `3ea0a5fa` feat: add a reproducible detection benchmark (Phantom Bench)
2. `ad40263d` feat: add XPath, PHP-eval and XXE targets to the detection benchmark
3. `63738965` docs: document the XPath, PHP-eval and XXE benchmark classes and seeds
4. `bc913b7a` docs: add this change report
5. `dd6fa82a` feat: render the benchmark scorecard as a self-contained web page
6. `ada1757d` feat: attribute each benchmark run's requests to the detector that made them
7. `dee8f4f7` feat: compare a benchmark run against a saved baseline

### New module `backend/app/bench/`

- `serving.py` — serves a target in-process on a random `127.0.0.1` port in its
  own thread; counts every request so a run can report its traffic cost. The
  request body is read once in the route and kept on the request, so handlers
  stay plain synchronous functions.
- `targets.py` — the target library. `BenchTarget` declares the weaknesses
  planted in it (`PlantedVuln`: CWE, kind, severity, address, parameter). One
  handler serves each target in two modes — `vulnerable` (exhibits every planted
  weakness) and `hardened` (the same routes done safely, exhibits none). The
  handlers emulate real vulnerable behaviour against each detector's own proof
  criteria (output encoding is the only XSS difference, a template route
  evaluates the arithmetic a template engine would, a shell route collapses the
  `$()` a shell removes, an XPath route draws a parser error on an unbalanced
  quote, a PHP route evaluates an expression only when written as code, an XXE
  route resolves a declared internal entity, and so on).
- `runner.py` — assembles the native scan pipeline exactly as a real scan does
  (crawler → behavioural detectors → signature stage), drives it in-process with
  a finding collector in place of the database, and runs each target in both
  modes. No model, no network, no DB.
- `scoring.py` — pure scoring. Recall from vulnerable-mode detections, precision
  from hardened-mode false positives, headline score = F1 × 100. A finding is
  credited to a planted weakness by shared CWE (address disambiguates two of the
  same CWE); an unplanted finding on the vulnerable target is reported as
  *unexpected*, never counted against precision.
- `suite.py`, `report.py`, `__init__.py` — suite orchestration, a Markdown
  report (headline score, recall/precision, per-CWE table, per-target
  breakdown), and the public API.

### CLI `backend/scripts/bench.py`

`python -m scripts.bench` with `--list`, `--only`, `--json PATH`,
`--markdown PATH`, `--html PATH`, `--quiet`, `--fail-under SCORE`. stdout/stderr
are reconfigured to UTF-8 so the report's box-drawing and check characters do not
raise on a Windows cp1252 console.

### HTML scorecard (`report.render_html`)

`render_html(card)` renders the scorecard as a self-contained web page — no
external font, stylesheet or script, a selected dark mode that follows the
reader's system preference, so it renders the same offline and is safe to commit
or attach to a build. It states the headline score, detection and precision
tiles, a per-CWE table and a per-target breakdown; status is always carried by a
glyph and a count, never colour alone (an accessibility requirement, not
decoration). The palette is the data-viz reference instance (fixed status
colours, magnitude meters in the sequential blue, ink/surface tokens per mode).
It is deterministic (reads only card fields, no clock or randomness), so its
output is unit-tested directly.

### Per-detector cost attribution

The run now attributes requests to the engine that made them, not only in total.
The runner reads the target's running request count around each engine's run
(engines run in sequence, so the delta is that engine's alone), and the figures
aggregate across targets into the `Scorecard` (`by_engine`), the JSON, and both
reports (a "Cost by detector" table). The attribution is exact — the per-engine
counts sum to the run's total — and plumbed additively (empty when a direct
`run_against` caller supplies no counter). On the current suite it shows the
signature stage is ~81% of all traffic (it probes many well-known paths) while
every behavioural detector is cheap: the per-detector read that "efficient
resource use" needs, which the single total could not give.

### Run-over-run comparison (`compare`)

`compare(baseline_json, current_json)` reads two scorecards in their JSON form
and returns a structured difference: the headline score and request-budget
deltas, which weakness classes improved, regressed, were newly covered or dropped
(each classified), and which detectors moved their traffic share.
`render_comparison_markdown(...)` renders it. On the CLI, `--baseline PATH` prints
the change after the report (a one-line delta under `--quiet`), and
`--fail-on-regression` exits non-zero when the score drops — a CI guard against
losing ground. The comparator is pure (two dicts in, a difference out), so it is
unit-tested without a live run, and it works against a baseline saved by an older
version of the benchmark. This turns the benchmark from a snapshot into a
progress instrument — the thing a "let's be first" push actually needs.

### Weakness classes covered (10 across 8 targets)

| CWE | Class | Target |
| --- | --- | --- |
| CWE-79 | Reflected XSS | reflected-echo |
| CWE-89 | Error-based SQL injection | sql-catalogue |
| CWE-22 | Path traversal | file-and-redirect |
| CWE-601 | Open redirect | file-and-redirect |
| CWE-1336 | Server-side template injection | template-and-shell |
| CWE-78 | OS command injection | template-and-shell |
| CWE-918 | Server-side request forgery | fetch-and-secrets |
| CWE-538 | Readable secret files (.env, .git/config) | fetch-and-secrets |
| CWE-1021 / CWE-1004 / CWE-693 | Missing frame/cookie/CSP hardening | missing-headers |
| CWE-643 | XPath injection | xpath-and-eval |
| CWE-94 | PHP code injection | xpath-and-eval |
| CWE-611 | XML external-entity (XXE) processing | xml-import |

Classes that share a reading are kept apart on purpose so no two detectors can
claim one route's behaviour: the XPath error carries no SQL wording, and the PHP
calculator evaluates an expression only when it is written as code and never as
a bare template expression.

### `seeds` mechanism (round 2)

`BenchTarget` grew a `seeds` field. Some weaknesses are not reachable from a
link — a readable secret at a well-known path, or an XML API a crawl of a static
site never discovers. The XXE target seeds an `xml_points` request into the scan
context's inputs the way an intercepting proxy would have supplied it, so the
XXE detector has a genuine request to resend. The runner feeds `target.seeds`
into `run_against`'s context inputs. This is the one general extension to shared
behaviour and it is additive (default empty).

## Test results

All from the worktree, system Python 3.13 (pytest + deps present; no venv
needed):

- `tests/test_bench_scoring.py` — 12 pure scoring tests. **pass**
- `tests/test_bench_targets.py` — ground-truth self-consistency: every
  vulnerable route exhibits its weakness and every hardened twin does not,
  checked by hitting the routes directly with **no detector in the loop**, so a
  target can never pass the suite by being too weak. **pass** (9 tests)
- `tests/test_bench_suite.py` — the full native pipeline against all targets and
  twins, held to its bar: 0 false positives on the hardened twins, every planted
  weakness detected, score == 100.0, every CWE class fully detected, traffic
  bounded, planted == 15. **pass**
- `tests/test_bench_report.py` — the report renderers from synthetic scores: the
  HTML page is complete and self-contained, states every result, pairs status
  with a glyph, escapes its content, renders identically for one card, and shows
  the per-detector cost table. **pass** (7 tests)
- `test_bench_suite.py` also asserts the per-detector attribution is exact (the
  per-engine counts sum to the run's total) and sensible (the crawler does real
  traffic).
- `tests/test_bench_compare.py` — the comparator from synthetic before/after
  scorecards: the headline deltas, each class classified (improved / regressed /
  new / removed / unchanged), improvements and regressions separated, detector
  cost deltas, and the no-change path. **pass** (6 tests)
- Combined: **39 passed** in ~33 s.
- `python -m scripts.bench --quiet`: `score 100.0/100 (detection 100% = 15/15,
  0 false positive(s), ~9,600 requests, ~33 s)`.
- `ruff check --select F,E9` on all changed files: clean.
- `tests/test_parity.py`: unaffected (the module adds no routes, MCP tools or
  API calls).

## Integration notes for the orchestrator

- The branch adds files under `backend/app/bench/`, `backend/scripts/bench.py`,
  `backend/tests/test_bench_*.py`, `docs/guides/benchmark.md`, its Russian mirror
  `docs/ru/guides/benchmark.md` and this report; it modifies no shared
  engine/runtime/scanner files, so it should merge without conflict against the
  other branches.
- The one shared docs files it touches are the two VitePress sidebars
  (`docs/.vitepress/config/sidebar.ts` and `.../ru/sidebar.ts`): the benchmark
  guide is registered in the Investigate section of both so it is linked in the
  rendered site (it was otherwise an orphaned page). Each change is a single
  additive line; a merge conflict there, if another branch also edits the
  sidebar, is trivial to resolve.
- `tests/test_bench_suite.py` runs the full pipeline (~33 s). It is a real
  regression guard: a detector change on another branch that lowers detection or
  adds a false positive will redden it. That is intended — it is the point of
  the harness — but the orchestrator should expect to **re-run it after the
  merge** and read any drop as a signal about the merged detector changes, not
  about this branch.
- The suite depends on the detectors' current proof criteria (e.g. the SQLi/
  XPath error patterns, the SSTI/PHP product constants, the XXE marker split).
  If a merged branch changes a detector's proof contract, the matching target
  handler in `targets.py` must move with it. Each handler documents the contract
  it emulates, so the mapping is explicit.

## Remaining problems / follow-ups

- **The research engine is unmeasured here.** The autonomous, model-driven
  pentester is the component that competes directly with autonomous AI security
  agents, and it is exactly what this model-free harness cannot score. A
  model-gated benchmark track (run on demand with a connected model, not in CI)
  is the natural next step; it would reuse this same target library as its ground
  truth so the two tracks are comparable.
- **Depth.** The targets are small and single-step by design. They bound and
  exercise the detectors; they are not a stand-in for real-application breadth.
  Raising the bar means more classes, deeper applications and authenticated /
  chained flows — but those must be scored in a separate tier that is *expected*
  to be partially solved, so a sub-100 score reads as "hard target", not "Phantom
  regressed". Adding such a tier without muddying the 100/100 guarantee of the
  core suite is the open design question.
- **Signature-stage request budget.** The new per-detector cost breakdown shows
  the signature stage spends ~81% of the suite's requests probing well-known
  paths. That is this benchmark measuring the native pipeline honestly, not a
  defect; but it points at a real efficiency lever in the scanner itself
  (deduplicating or scoping those probes). That work belongs in the scanner, not
  this harness, and the scanner is another branch's lane — flagged here so the
  orchestrator can route it.
