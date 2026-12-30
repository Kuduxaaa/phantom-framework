# M11 engineering status — the plan lane and its seams

A short map for anyone picking up the open M11 work: what the operation-plan
lane ships today, the seams where real work plugs in, and what is not wired to
anything yet. Full narrative: [operation plans](../guides/operation-plans.md)
and [the roadmap](m11-autonomous-operations.md).

## What exists (shipped, tested, on `main`)

- **The control plane** (`app/core/plan`): the objective graph (prereqs:
  blocked-by / any-of / required facts), the ordered ready frontier, facts with
  evidence and transitive invalidation, replan without rewriting history,
  attack paths with composite severity, kill-chain `reach` (is the deepest path
  a complete chain, entry → impact), ATT&CK `coverage`, seven methodology
  playbooks, the finish gate (`assess` → ready/active/stuck/won/done), and
  parallel `capacity` (fair request-budget share).
- **The automated dispatcher** (`app/core/plan/dispatcher.py`): `drive`
  (serial) and `drive_async` (real concurrency, saturates the ceiling), both
  re-checking the engagement gate each tick and folding results back in.
  `threaded(executor)` runs a blocking executor in a worker thread so
  `drive_async` overlaps real tools instead of serializing.
- **Real-tool executor bindings** (`app/core/plan/executors.py`): `header_scan`,
  `access_probe` (the access judge → IDOR/BOLA), `sqli_error_probe`, and the
  generic `detector_probe` seam for the rest of the scanner-verdict family.
- **Surfaces**: REST `/operation-plans` (+ `/frontier`, `/progress`,
  `/attack-paths`, `/capacity`, `/from-sinks`) and the `plan_*` MCP tools;
  persistence in `operation_plans` / `plan_objectives` / `plan_facts`.
- **SAST→DAST bridge** (`app/core/plan/bridge.py`): `objectives_from_sinks`
  turns static sinks into dynamic-confirmation objectives; `/operation-plans/from-sinks`
  commits a plan from sink descriptors.

## The seams (where real work plugs in)

- **Executor seam** — `Executor` / `AsyncExecutor`. A caller runs
  `drive_async(plan, threaded(executor))`; the loop never runs a scanner
  itself. Autopilot or an agent harness supplies the executor.
- **`agent_executor(run)`** — supply `run(AgentBrief) -> StepResult`, the
  LLM-agent loop. The brief carries the objective and the won state it inherits.
- **`detector_probe(decide)`** — supply `decide(objective, inputs) ->
  Optional[(severity, evidence)]` that runs a pure `app.core.scanners.*`
  verdict. Binds the whole family (XSS, SSTI, traversal, cmdi, nosqli, xpathi,
  redirect, XXE) with no new dispatcher code.
- **`objectives_from_sinks(sinks)` / `/from-sinks`** — takes sink descriptors
  (title, cwe, file, line, affected_url/parameter), decoupled from any store.
- **Read endpoints + the `plan.updated` event** — the backend a live view
  reads and refetches on.

## Not wired to anything yet (the open items)

1. **Live plan view** — a UI over the read endpoints + `plan.updated`; the
   backend is ready, there is no frontend. (frontend lane)
2. **Research-stage hypothesis parallelism** — the research stage is still
   serial (`app/runtime/research/work.py`, "most promising … one at a time");
   it can adopt `capacity` + `drive_async` + `threaded`. (research lane)
3. **Model tiering** — cheap triage / strong proof; agent-model layer, also
   [M13](m13-evaluation-model-ops.md).
4. **The agent runtime behind `agent_executor`** — no production loop supplies
   `run` yet. (Autopilot)
5. **A stored-findings → sinks adapter and the scanner picking confirmations
   off the frontier** — `detector_probe` and `from-sinks` have no production
   caller yet; a read-only `FindingRepository` adapter into sink descriptors is
   the next plan-lane step.
