# Handoff — agent `shin`

Branch: `shin/evolution` (5 commits ahead of `main`). Worktree-isolated; no other agent's
files touched. Every change is additive and independently integrable.

## Lane

Research **orchestration** — the autonomous, code-driven scan-research loop in
`app/runtime/research/` (work.py, runtime.py) plus the additive schema/service/doc surface
around it. Deliberately left alone: `app/core/research/*` (proof subsystem, raiden's lane),
scanners/engines, scan_runner, notifications, and the frontend.

## Why this work

The autonomous scan-research engine — LOOK → TEST → PROVE → CHECK, orchestrated by code
rather than by the model — is Phantom's benchmark-relevant autonomy path (XBOW / CyberGym /
BountyBench run against a stated target and objective). Two gaps blocked it from being
competitive on directed benchmarks:

1. The loop was purely open-ended. A benchmark gives you an objective; the engine had no way
   to take one and bias its hypotheses toward it.
2. Each hypothesis started cold. A follow-up hypothesis could not see the concrete HTTP
   requests its parent's proof rested on, so multi-step findings (chain A to reach B) were
   left to luck.

## Changes

**1. Directed objective (`ddf8cdec`)**
- `ResearchOptions.objective` (optional, ≤2000 chars) — surfaced end-to-end through the REST
  scan config and, because the MCP scan-create tool takes the full `ScanConfig`, to agents too.
- `Work.aim()` injects the objective into the LOOK and TEST framing. CHECK is deliberately
  **not** given the objective — the independent verifier must not be told what to conclude.

**2. Directed persistence (`62815738`)**
- A scan with an objective keeps reflecting for more look-turns (`DIRECTED_LOOKS = 6` vs the
  open-ended `MAX_LOOKS = 3`), so a directed run pursues its target instead of winding down early.

**3. Evidence-carrying chain (`3a72b217`)**
- `Work.lineage()` now appends each ancestor hypothesis's evidence flow ids plus a `flow_get`
  hint, so a follow-up hypothesis can read the exact requests an earlier test rested on and
  build a multi-step proof on them. (`flow_get` reads any workspace flow by id — confirmed not
  hypothesis-scoped.)

**4. Observability (`824279f3`)**
- The objective now shows in the live REST research view (`ScanResearch.objective`) and in the
  agent-facing `overview()`, so an operator or agent can see what a running scan is aimed at.

**5. Docs (`4c266963`)** — en + ru guide sections, changelog bullets.

## Tests — all green

Added to `backend/tests/test_scan_research.py` (new tests only; no existing test weakened):
- objective steers LOOK and TEST but **not** CHECK; appears in summary, REST view, agent overview
- without an objective the research stays open-ended
- a follow-up is given the requests its parent rested on (lineage evidence)
- an objective lets the research keep looking (6 directed vs 3 open-ended hypotheses)

Verification runs (in this worktree):
- `tests/test_scan_research.py tests/test_scan_result_integrity.py` → **42 passed**
- earlier: test_scan_defaults + test_parity + test_scan_result_integrity + test_scan_coverage
  → 35 passed; test_mcp_research_resources + test_scanner_imports → 3 passed

## Integration notes

- No collisions expected: changes are additive and confined to the files in the diff-stat below.
- `objective` defaults to empty everywhere, so existing scans and callers are unaffected.
- Parity: no new route / MCP tool / api call was added (objective rides the existing
  `ScanConfig` surface), so the parity matrix did not need regenerating.

## Remaining / not done

- The objective biases framing only; it does not yet re-rank or prune hypotheses. A natural
  next step is to let TEST order candidate hypotheses by relevance to the objective.
- Directed-persistence cap (6) is a fixed constant, not yet tuned against a real benchmark run.
- No benchmark harness wiring here — that is raiden's proof/bench lane; this work feeds it.
