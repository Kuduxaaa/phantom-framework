# Operation plans

An operation plan is the orchestrator's executable work graph for one
authorized engagement ([M11](../roadmap/m11-autonomous-operations.md)). Where
[Autopilot](autopilot.md) drives a single scan from a goal and
[Scan research](scan-research.md) tests one hypothesis at a time, a plan holds
a whole engagement as a graph of bounded objectives whose edges are real
prerequisites — so work is dispatched in dependency order, state carries from
one objective to the next as recorded facts, and disproven evidence rolls back
everything that rested on it.

A plan never widens scope or authorization. Every objective runs inside the
engagement's scope, rules and emergency stop, exactly as any other work; the
ready frontier says what *may* run next, never that it is authorized.

## Objectives and prerequisites

An objective has a stable `key`, a `title`, and optional prerequisites. Three
forms combine, and each is a real gate, not advice:

- **`blocked_by`** — every listed objective must be completed.
- **`any_of`** — from each group, at least one objective must be completed.
- **`required_fact_ids`** — each fact must hold: a completed producer and a
  recorded evidence path.

`phase`, `priority` and `parent_key` explain the work; they never substitute
for a prerequisite. A `parent_key` makes an objective an umbrella: parents are
not dispatched, only their leaf objectives are, and a parent is *met* once its
children finish.

A committed graph is validated as a whole. Forward references within the one
commit are fine; an empty or duplicated id, a prerequisite or parent that names
an unknown or self id, an empty `any_of` group, a required fact that no
objective produces, or a cycle in the prerequisite or parent graph is refused.

## The ready frontier

The **ready frontier** is the pending leaf objectives whose prerequisites all
hold — the objectives the orchestrator may dispatch now. It is recomputed after
every change and returned on every read as `ready`. An objective whose
prerequisites are not met sits `blocked`; when a prerequisite is satisfied it
moves to `pending` and joins the frontier.

## Facts and invalidation

A completed objective records a **fact** — a value a later objective needs,
backed by evidence. A fact is only satisfied by a recorded, un-revoked fact
whose producer completed and whose evidence path is set; the producer must
declare the fact in its `produces_fact_ids`. This is how won state chains: a
credential or token one objective proves becomes an input to the next.

When evidence is disproven or lost, **revoke** the fact with a reason. Every
objective that depended on it and kept no other route becomes blocked,
transitively — including work that had already completed on its strength, and
the facts those objectives produced in turn. An objective that still has a
satisfied route (another `any_of` member, an alternative producer) stays valid.

Infrastructure errors and scope refusals **block** an objective with a reason;
they do not become findings.

## Outcomes

Completing an objective records a typed outcome:

- **`finding`** — a weakness was proven; an evidence path is required.
- **`no-finding`** — tested, nothing found.
- **`objective-met`** — the objective was achieved (an evidence path is
  required); used for umbrella objectives met by their children.

## Revisions

Every committed change bumps the plan's `revision`. Every change that edits an
existing plan carries the `expected_revision` it was built on; if the plan has
moved on since, the change is refused with a conflict rather than overwriting
work. Read the plan to get its current revision before advancing it.

A **replan** re-commits the whole graph: it may rework pending or blocked
objectives and add new ones, but it must carry objectives that are already
active, completed or cancelled through unchanged — a replan cannot silently
rewrite or drop work under way.

## Attack paths

Because won state flows along the graph as facts, the plan already holds the
chain: an **attack path** is read straight off it. Its nodes are the completed
objectives that proved something (a finding or an objective met); its edges are
the real links between them — a recorded, un-revoked fact one produced that the
next required (the won state carried forward), or an explicit prerequisite. The
maximal chains of two or more such objectives, longest first, are the attack
paths; each link carries its own evidence and the facts it received, which is
the control that rules out coincidence. So a chain such as SQL injection →
extracted credentials → authenticated IDOR is shown composing into a
higher-severity outcome, with per-link proof. Read it with `plan_attack_paths`
or `GET /operation-plans/{id}/attack-paths`.

Each path also composes a **severity**: the worst severity among its links,
raised one level (capped at critical) when the chain crosses three or more
ATT&CK tactics — because a long cross-tactic chain is worse than its worst
single step. A link's severity is the one recorded when the objective
completed (`severity` on the completion), so three chained mediums that reach
across recon, initial access and lateral movement surface as a critical path,
not three separate mediums.

## The automated dispatcher

Everything above is also wired into a control loop that drives a plan to
completion by itself: `app.core.plan.dispatcher.drive`. Each tick it re-checks
the engagement gate (the emergency stop), asks `capacity` how many ready
objectives the concurrency ceiling allows, hands each to an **executor**, and
folds the proven result back in — so a fact one objective produces unblocks
the next on the following tick — until the finish gate reports done, won or
stuck. The executor is the one thing injected: an LLM agent harness or
Autopilot runs the objective with real tools inside the engagement's scope and
rules, and returns what it proved. The loop itself never runs a scanner,
widens scope or relaxes the gate; it only decides what may be dispatched and
records the result. So the same control flow serves both an agent pulling the
frontier by hand (via `plan_dispatch`/`plan_advance`) and a fully automated
run.

`drive` runs objectives one after another; `drive_async` runs them with real
concurrency, keeping up to `max_active` in flight at once and starting a new
ready objective the moment a slot frees — so one slow line cannot stall the
rest — while still holding each dependent until the fact it needs has been
produced.

The executors that bind the loop to Phantom's real tools live in
`app.core.plan.executors`, so the pure graph and dispatch code stays free of
that dependency. `header_scan` is the first: it runs the real security-header
detector (`app.core.scanners.headers`) on a target's captured response,
writes the issues it finds to the engagement workspace as the objective's
evidence, and returns a finding carrying the worst issue's severity — so a
weak target completes as a proven medium finding and a hardened one as a clean
no-finding, decided by the same detector the scanner uses. `access_probe` is
the second: it drives the real access judge (`app.core.access.judge`) across
two identities, so an objective that replays a resource as another account
completes as a proven high IDOR / BOLA finding when that account received the
owner's own data, and as a clean no-finding when the endpoint is scoped — the
top paid bug-bounty class, run inside the same gated, chained loop as every
other objective. `sqli_error_probe` is the third: it reads the response a
quote-closing probe drew and asks the real SQL-error oracle
(`app.core.scanners.sqli.error_engine`) whether a database error surfaced, so
a body that names MySQL, PostgreSQL or SQLite completes as a proven high
SQL-injection finding and a clean response as a no-finding. The dispatcher
driving all three real detectors end to end — through the synchronous loop and
the concurrent `drive_async` + `threaded` path alike — is covered by
`tests/test_plan_executors.py`.

`detector_probe` is the general seam for the rest of the family. Rather than a
new dispatcher binding per bug class, it takes a `decide` callback that runs
any of Phantom's pure scanner verdicts (`app.core.scanners.*` — XSS
reflection, SSTI, path traversal, command / NoSQL / XPath injection, open
redirect, XXE) over an objective's captured inputs and returns the severity
and evidence on a confirmed hit or nothing on a clean result. So the whole
attack surface reaches the autonomous loop through one contract: the detector
decides the bug class, the dispatcher only folds the verdict back
(`tests/test_plan_executors.py` drives the real SSTI oracle through it).

An LLM agent is itself just an executor that chooses its own tools, and
`agent_executor` is the seam for it: given an agent loop, it builds an
`AgentBrief` for each objective — the objective and the won state it carries,
naming none of the plan's own types — hands it to that loop, and folds the
verdict back in, so the won state one objective proves is briefed into the
next. The agent loop (an Autopilot turn, a provider harness) stays the
caller's; this adapter only translates, keeping the plan free of any agent
runtime. An agent that gets nowhere on an objective is a no-finding, so the
loop moves on rather than stalling.

## From a static sink to a dynamic proof

A source-code scan reports a tainted value reaching a dangerous call — a SQL
string, a shell command, a template — and names the line, the CWE and, when it
could follow the route, the endpoint the sink is reached through. On its own
that is a suspicion. `app.core.plan.bridge.objectives_from_sinks` turns each
such sink into a plan objective to confirm it against the running application,
placed in the kill-chain phase its weakness class sits in (injection →
execution, reflected XSS → initial access, SSRF → discovery, traversal and XXE
→ collection). The objective produces one fact named for the code location,
`sink:<file>:<line>`, so completing the dynamic check records the proof against
the exact source line the scan flagged — the round trip between static and
dynamic. A sink the scan could not route to an endpoint is skipped, since there
is nothing to confirm it against, and the objectives it emits validate and
drive like any other graph.

`POST /operation-plans/from-sinks` and the `plan_from_sinks` MCP tool expose
this: give them the sink descriptors a source-code scan produced and they
commit the confirmation plan, ready to dispatch. Where the sinks come from —
a live scan, an import, or stored findings — is the caller's concern, so the
plan surface stays decoupled from the findings store.

## Parallel dispatch

The ready frontier is independent by construction — being ready means no
objective in it waits on another — so more than one line of work can run at
once. `plan_capacity` (or `GET /operation-plans/{id}/capacity`) is the pure
accounting a dispatcher consults: given a concurrency ceiling (`max_active`),
it reports the free slots, the ready objectives that fill them in dispatch
order, and, given a shared `request_budget`, each concurrent line's even share
of it — so one line cannot starve the rest. It accounts only and dispatches
nothing; every request a dispatched objective sends still passes the
engagement gate (scope, rules, budget, emergency stop).

`drive_async` turns that budget into real concurrency, but its executor must
be async; the real tools are blocking (a scanner waits on the network, the
access judge on captures, an agent loop on a model). `threaded` bridges the
two: it wraps a synchronous executor so each run happens in a worker thread,
and `drive_async(plan, threaded(header_scan(...)), max_active=3)` then runs up
to three blocking tools at once, overlapping instead of serializing on the
event loop — real parallelism for the I/O-bound work that fills an engagement.

## Progress and the finish gate

An operator that dispatches the ready frontier in a loop needs to know when to
stop and when it cannot go on. `plan_progress` (or
`GET /operation-plans/{id}/progress`) is that finish gate: counts by status,
the ready frontier, and a single **state** word to act on — `ready` (dispatch
the frontier), `active` (work in flight), `stuck` (nothing ready or running
but work remains — replan or escalate), `won` (every objective final, with a
proof), `done` (every objective final, none proven) or `empty`. It also lists
each objective still in the way with the reason it waits — a prerequisite not
yet complete, or a fact not yet produced — so the operator knows exactly what
to produce or replan next rather than spinning. It also carries the
engagement's **severity** — the worst the plan has reached, attack-path
composition included — so how bad the engagement is right now reads off the
same gate.

## Playbooks

Starting a plan from a blank page wastes the methodology an experienced
operator already carries. A **playbook** is that methodology as a
ready-to-commit graph for a kind of engagement — `web-app`, `api`,
`external-network`, `supply-chain`, `authentication`, `cloud` and `mobile`.
Its objectives carry real prerequisites and facts, so the
method is in the graph, not a prose checklist: mapping comes before testing, a
credential one step extracts becomes the next step's input, and each objective
is tagged with its ATT&CK tactic so the plan reads as kill-chain progress from
the first commit. List them with `plan_playbooks`, then commit one with
`plan_from_playbook` (or `POST /operation-plans/from-playbook`) and replan as
the operation learns — a playbook is a starting point, not a script.

## Kill-chain coverage

An objective's `phase` may name a MITRE ATT&CK Enterprise tactic
(`reconnaissance`, `initial-access`, `privilege-escalation`,
`lateral-movement`, `command-and-control`, `exfiltration`, … — common
shorthand like `recon`, `privesc`, `c2` and `exfil` is understood). Kill-chain
coverage then reads the plan as progress across the chain: the fourteen tactics
in order, each **proven** (something in it is proven), **attempted** (work
exists, nothing proven yet), **planned** (only pending objectives) or
**absent** (the plan does not touch it), plus a bucket for phases that name no
tactic. It shows at a glance which phases of an engagement are done and which
are gaps. Read it with `plan_coverage` or `GET /operation-plans/{id}/coverage`.

Coverage reads the whole plan tactic by tactic; the attack-paths read answers
the sharper question — does any single *proven chain* run the whole way? Its
`reach` is the kill-chain reach of the deepest path: the distinct tactics that
one path touches in order, its first and last, and whether it is `complete` —
starting at the way in (reconnaissance, resource development or initial access)
and reaching Impact. A complete reach is a demonstrated end-to-end attack
rather than a set of fragments, which is the whole point of chaining findings
into a plan. It travels on `plan_attack_paths` and `GET
/operation-plans/{id}/attack-paths` beside the paths themselves.

## Surface

Over REST, under `/operation-plans`:

| Method & path | Does |
| --- | --- |
| `GET /operation-plans` | List plans (optionally by conversation or target). |
| `POST /operation-plans` | Commit a new plan from a validated graph. |
| `GET /operation-plans/{id}` | One plan with its objectives, facts and ready frontier. |
| `PUT /operation-plans/{id}` | Replan against the revision it was built on. |
| `GET /operation-plans/{id}/frontier` | The ordered ready frontier, each objective with its brief. |
| `POST /operation-plans/{id}/dispatch` | Dispatch the next ready objective and return its brief. |
| `GET /operation-plans/playbooks` | The methodology playbooks. |
| `POST /operation-plans/from-playbook` | Commit a plan from a playbook. |
| `POST /operation-plans/from-sinks` | Commit a plan that confirms static-analysis sinks dynamically. |
| `GET /operation-plans/{id}/attack-paths` | The attack paths the plan composes. |
| `GET /operation-plans/{id}/progress` | Where the plan stands — the finish gate. |
| `GET /operation-plans/{id}/capacity` | What may be dispatched in parallel now, and each line's budget. |
| `GET /operation-plans/{id}/coverage` | Kill-chain coverage across the ATT&CK tactics. |
| `PUT /operation-plans/{id}/objectives/{key}` | Advance one objective. |
| `POST /operation-plans/{id}/facts` | Record a fact. |
| `POST /operation-plans/{id}/facts/{key}/revoke` | Revoke a fact. |

The same use cases are MCP tools for an agent: `plan_playbooks`,
`plan_from_playbook`, `plan_from_sinks`, `plan_commit`, `plan_replan`, `plan_list`, `plan_get`,
`plan_frontier`, `plan_dispatch`, `plan_attack_paths`, `plan_capacity`,
`plan_progress`, `plan_coverage`, `plan_advance`, `plan_record_fact` and
`plan_revoke_fact`. Progress is
published on the realtime channel as `plan.updated`.
