# M11 — Autonomous operations: orchestration, attack paths and web depth

Phantom already runs a research stage that forms hypotheses, tests them and
verifies each one apart from the model's claim ([Scan research](../guides/scan-research.md)),
and an [Autopilot](../guides/autopilot.md) that drives a scan from a goal,
verifies and reports. Both work one hypothesis at a time and stop at a single
proven weakness. This milestone turns that into an operator that plans a whole
engagement, carries state between findings, and escalates. Except where noted,
none of this is built yet.

### ORCHESTRATOR — The operation plan as an executable graph [P1]

The operation-plan foundation and the agent-driven control plane are shipped
([Operation plans](../guides/operation-plans.md)): the graph, its ordered ready
frontier with per-objective briefs, facts and invalidation, revisions and
replan, and a dispatch seam — over REST (`/operation-plans`) and as MCP tools
(`plan_commit`, `plan_frontier`, `plan_dispatch`, `plan_advance`, …). The
automated dispatcher is shipped too, as a control loop (`drive`/`drive_async`)
that pulls the gated frontier and folds results back in by itself, with an
injected executor as its one seam to the outside. The first real executor
binding is shipped as well: `header_scan` drives the real security-header
detector so an objective completes as a genuine finding with real evidence
(`app.core.plan.executors`, proven in `tests/test_plan_executors.py`). What
remains is widening that binding to the rest of the tools and to an LLM agent
executor (Autopilot's domain) and the live view.

- [x] A planner that commits an operation plan: a graph of bounded objectives with real prerequisites (blocked-by, any-of, required facts), not a flat to-do list. Forward references within one commit are valid; duplicate or missing ids, self-edges, cycles and impossible completion order are rejected.
- [x] A ready frontier: only objectives whose prerequisites and evidence are satisfied are dispatched, and the engagement gate (scope, RoE, request budget, emergency stop) is re-checked before every dispatch. Readiness never grants scope or tool authorization. — The ordered frontier, per-objective briefs and the dispatch seam are built; an agent-driven dispatch pulls ready work and every request it sends still passes the engagement gate. The automated dispatcher is built as a control loop (`app.core.plan.dispatcher.drive`): each tick it re-checks the engagement gate (the emergency stop), asks `plan_capacity` how many ready objectives the concurrency ceiling allows, hands each to an injected executor, and folds the proven result back in so a produced fact unblocks the next objective — until the finish gate says done, won or stuck. The executor is the seam to the outside: an LLM agent harness or Autopilot runs the objective with real tools inside the engagement's scope, and the loop never runs a scanner or relaxes the gate itself. The loop is proven end to end against a stand-in executor and through the public API (`tests/test_plan_dispatcher.py`, `test_plan_api.py::test_exit_gate_end_to_end`): a committed chain is driven to a composed attack path with per-link evidence. The finish gate the loop reads between dispatches is built: `plan_progress` (and `GET /operation-plans/{id}/progress`) reports counts, the ready frontier and a single state word — ready, active, stuck, won, done or empty — plus what each remaining objective waits on, so the loop knows when to dispatch, when to replan or escalate (stuck), and when to stop (done/won).
- [x] Facts with evidence: a completed objective records a typed outcome — finding, no-finding or objective-met — and a workspace evidence path; a declared fact needs a completed producer and a recorded artifact, and infrastructure errors or scope refusals block an objective rather than becoming findings.
- [x] Invalidation: when evidence is disproven or lost, the fact is revoked with a reason and its dependents become blocked transitively, including downstream facts; an objective with another satisfied route stays valid.
- [x] Replan without rewriting history: a replan changes pending or blocked work only; active, completed and cancelled objectives are immutable, and a stale plan revision is rejected.
- [ ] Live plan view: the objective graph, its ready candidates, decisions and evidence shown as they happen, with redirect, pause and stop. — The groundwork is Autopilot's: a run already publishes a timeline and can be paused, resumed, stopped and redirected; this item is the plan graph behind it, not the single-goal line it has today.

### CHAINING — State across findings [P1]

- [x] Carry won state between steps: a credential, token or session proved by one finding becomes an input to the next, so a chain such as SQL injection → extracted credentials → authenticated IDOR can be built. — Shipped as the plan's facts: a completed objective records a fact with evidence, and a dependent objective's brief carries it as a resolved input (`required_fact_ids` → `inputs`). The research stage still only expands variants of a confirmed finding; the plan is where one finding's output becomes another's entry.
- [x] An attack-path record: how a chain of findings composes into a higher-severity outcome, with each link's own evidence and the control that rules out coincidence. — Shipped: `plan_attack_paths` (and `GET /operation-plans/{id}/attack-paths`) reads the maximal chains of proven objectives off the plan, linked by a carried fact or an explicit prerequisite, each link carrying its evidence and the facts it received. Each path composes a severity from its links — the worst, raised one level when the chain crosses three or more ATT&CK tactics — so a long cross-tactic chain reads as worse than its worst single step. The read also reports the deepest path's kill-chain `reach` — the tactics it spans and whether it is `complete`, running from the way in (reconnaissance, resource development or initial access) through to Impact — so a demonstrated end-to-end attack is distinguished from a set of fragments.
- [x] Let a static or suspected sink become a targeted dynamic check on the endpoint that reaches it, and let the dynamic result return to the code line — the two open SAST↔DAST items in [M10](m10-code-and-autonomy.md), which this chaining model is the natural home for. — The orchestration side is shipped: `app.core.plan.bridge.objectives_from_sinks` turns each static sink (a source-code scan's `title`, `cwe`, `file`, `line`, and the `affected_url`/`affected_parameter` it reaches, as `app.core.findings.formats` reports them) into a plan objective to confirm that weakness on its endpoint, placed in the kill-chain phase its CWE class sits in (injection → execution, XSS → initial access, SSRF → discovery, traversal/XXE → collection). The objective produces one fact named for the code location (`sink:<file>:<line>`), so completing the dynamic check records the proof against the exact source line — the round trip. A sink the scan could not route is skipped; the emitted objectives validate and drive like any other graph (`tests/test_plan_bridge.py`). The surface is shipped too: `POST /operation-plans/from-sinks` and the `plan_from_sinks` MCP tool take sink descriptors and commit the confirmation plan, so an operator or agent turns a static scan straight into a driveable graph (`tests/test_plan_api.py`). What remains is a thin adapter that reads stored static findings into those descriptors (findings' lane) and the scanner picking the confirmation up off the frontier (Autopilot's).

### AUTHZ — Multi-identity testing [P1]

- [ ] Provision or accept two or more identities for a run and keep their sessions apart, so testing can act as each in turn.
- [x] Diff responses across identities to prove IDOR / BOLA and broken function-level authorization — the first-class autonomous flow for the top paid bug-bounty class, which a signature scanner cannot reach on its own. — The cross-identity verdict is the mature access judge (`app.core.access.judge`): it compares a second identity's answer with the owner's and calls it `same` (the owner's own data came back), `different`, `refused` or `failed`, and `row_state` rolls a resource up to `exposed`, `open` or `protected`, with admin-path detection for function-level authorization. It is now an autonomous plan flow: the `access_probe` executor (`app.core.plan.executors`) drives that judge from an objective, so a cross-identity exposure completes as a proven high finding with the verdict as its evidence, and a scoped endpoint as a clean no-finding (`tests/test_plan_executors.py`).
- [x] Extend the broken-access matrix (`access_check`, today a read surface the research model browses) into a flow the operator drives end to end. — The matrix the model browses (`access_check`) and the plan now meet: an operation-plan objective runs the real judge through `access_probe` and records the exposure as a fact with evidence, so broken access is proven inside the same gated, chained control loop as every other objective rather than only read off a surface.

### PARALLELISM — More than one line of work [P1/P2]

- [ ] Test independent hypotheses and ready objectives in parallel within the shared request budget, instead of strictly serial "most promising first", with per-objective budget accounting so one line cannot starve the rest. — The accounting is built: `plan_capacity` (and `GET /operation-plans/{id}/capacity`) reports the free concurrency slots, the independent ready objectives that fill them, and each concurrent line's even share of a shared request budget. The dispatcher consumes this to dispatch the independent frontier up to the ceiling: `drive` runs the lines one after another, and `drive_async` runs them with real concurrency — keeping up to `max_active` in flight and starting a new ready objective the moment a slot frees, so one slow line cannot starve the rest (`tests/test_plan_dispatcher.py` proves the ceiling is saturated). The executor binding to real tools has begun — `header_scan` and `access_probe` drive the real header detector and access judge (`app.core.plan.executors`); what remains is widening it to the rest of the tools and to an LLM agent executor, and running those lines in genuinely parallel processes.
- [ ] Model tiering for cost: a cheap model triages and orders the work, a strong model writes and checks the proof (also in [M13](m13-evaluation-model-ops.md)).

**Exit gate:** On a practice application, the operator commits an operation
plan, proves a chain where one finding's output enables the next, and reports
the composed attack path with per-link evidence, without ever leaving its
scope or widening its own authorization.
