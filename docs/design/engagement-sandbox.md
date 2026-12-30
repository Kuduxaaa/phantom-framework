# Design — the per-engagement operations sandbox

Status: agreed; phase 1 is built (`app/runtime/operations.py`), the rest is
not. Milestone: [M12 — full kill-chain](../roadmap/m12-kill-chain-post-exploitation.md),
KILL-CHAIN item 6 ("a per-engagement isolated sandbox") and SAFETY ("the gate
scales with the reach").

## Why

Phantom already has an agent sandbox ([agent sandbox](../guides/agent-sandbox.md),
`app/runtime/sandbox.py`, `app/services/sandbox_service.py`). It is two Docker
containers made from one image and shared across the whole Phantom instance:

- a **tools** container — a bridge network and the host gateway, the workspace
  mounted read-only, running only the vetted command lines
  `app.core.sandbox_tools` builds; and
- a **files** container — the workspace mounted read-write and **no network**,
  running the agent's own shell commands.

Both drop all Linux capabilities (bar the few apt and raw sockets need), set
`no-new-privileges`, mount no host folder and never see the Docker socket. Scope
is enforced in `SandboxService` *before* Docker is touched: each tool is handed
exactly one target, checked against the workspace scope, the excluded networks,
the engagement rules and the emergency stop, from an allowlist of options so no
tool can name a second host.

That model is right for **proof** work, where Phantom drives every external
command itself and can vet each one's single target. It does not carry to
**post-exploitation**, and the gap is two-fold:

1. **The code that runs is no longer Phantom's.** A foothold shell, a privilege-
   escalation exploit, a lateral-movement step or a C2 implant runs *inside* the
   sandbox and decides its own actions. There is no per-command target for
   `SandboxService` to vet, so service-layer scope checks cannot bound it. The
   boundary has to move to where the code cannot argue with it: the **network**.

2. **One shared sandbox cannot hold several engagements apart.** Today a single
   workspace volume and a single pair of containers are reused for every
   workspace. A foothold's artifacts, a captured credential or an implant from
   engagement A would sit in the same volume and the same containers that
   engagement B uses. M12 requires one engagement to map to one isolated
   sandbox, torn down with the run.

## Goal and non-goals

**Goal.** One authorized engagement maps to one isolated operating-system
sandbox: a real shell, a workspace of its own, and **no network reach beyond the
engagement's authorized scope** — default-deny egress, enforced by the sandbox
itself rather than by vetting each command. Nothing escapes it (no host, no
socket, no sibling engagement), every post-exploitation action inside it is
gated and recorded, and the whole thing is destroyed when the run ends or the
emergency stop is pulled.

**Non-goals.** This design does not add any specific offensive capability —
no foothold technique, no C2 integration, no escalation module. Those are the
other M12 items; they are the *tenants* of this sandbox and each lands behind
the action-class gate with the user's review. This design is only the bounded
room they run in. It also does not weaken or re-implement the engagement gate,
the scope model or the audit chain; it consumes them.

## The two shifts

### From shared to per-engagement

Resources become keyed by the run: container and volume are both
`phantom-ops-<instance>-<run>`, and carry the two as labels. The instance part
is a digest of what tells two Phantom instances apart on one Docker daemon —
machine, files directory, bind address and database — so one instance never
removes or reuses another's containers, even two on the same machine that share
a files directory but bind different ports; it stays the same across a restart,
so an instance still clears what a crash of its own left. The existing global tools
and files containers stay as they are for proof-stage agent work; the new
**operations** container is per-engagement and is the only one given a scoped,
live network together with a writable shell. Two engagements never share a
container, a volume or a network, so nothing one leaves behind is visible to the
other.

### From service-vetted targets to a network boundary

The engagement scope (`app/core/scope`, resolved through `scope_resolve`, with
the excluded networks `resolved_refusal` already applies) yields the set of
in-scope hosts, CIDRs and ports. That same resolved scope becomes the sandbox
network's **egress allowlist**. Egress is **default-deny**: a packet to anything
not in the allowlist is dropped by the sandbox, not by Phantom reading a
command. So a foothold shell that tries to reach a host out of scope simply
cannot, whoever typed the command — the property M12 states as "no network
beyond its authorized scope."

Service-layer checks do not go away. The action-class gate
(`app/core/plan/actions.py`) still decides *whether* a post-exploitation action
may run at all, and destructive actions still wait for a human. The network
boundary is the second, independent control for the actions whose code Phantom
does not get to inspect first — defence in depth, not a replacement.

## Enforcing the scoped network

Three ways to bound egress, with the trade-offs that matter here (Phantom's
sandbox commonly runs on Docker Desktop for Windows and macOS, where raw host
`iptables`/`nftables` on the daemon host is not available to us):

- **A — per-engagement internal Docker network + a scoped forward proxy.** The
  operations container joins a Docker `internal` network whose only other member
  is a small Phantom-owned proxy. `internal` alone is not enough: it removes the
  route outwards, but the container can still reach services of the Docker host
  at the bridge's gateway address. Phase 2 has to close that too (the bridge's
  `isolated` gateway mode, on a Docker that has it) and to refuse to start where
  it cannot. The proxy accepts
  connections only to the resolved in-scope hosts and ports and refuses the
  rest; it is also the natural place to count requests against the engagement's
  budget and to drop everything the instant the emergency stop is pulled.
  *Pro:* portable across Docker Desktop and Linux; one choke point that already
  speaks the engagement's language (scope, budget, stop). *Con:* only carries
  protocols the proxy understands (HTTP/S and a generic TCP connect cover most
  of what post-exploitation needs; raw/ICMP do not traverse a connect proxy).

- **B — a per-engagement gateway container with `nftables`.** The operations
  container's only route is a sibling gateway container that owns an
  allowlist ruleset built from the resolved scope. *Pro:* enforces at layer 3/4,
  so any protocol is bound, not just proxied ones. *Con:* the gateway needs
  `NET_ADMIN`; correctness rests on the ruleset and on DNS being pinned to
  resolved addresses so a name cannot be re-resolved to an out-of-scope IP.

- **C — rules inside the operations container.** Simplest to wire, but the
  tenant code runs there with a shell; it must not be able to edit its own cage,
  so this is rejected on its own and kept only as a redundant inner layer.

**Recommendation:** start with **A** (portable, and the proxy reuses scope,
budget and stop directly), and offer **B** where raw-socket techniques are in
scope and the daemon host supports it. Whichever is chosen, the allowlist is
derived once from the resolved scope at sandbox creation and re-derived if the
scope changes; names are pinned to the addresses they resolved to, so a later
re-resolution cannot smuggle a target out of scope (the control `scope_resolve`
already applies for scans).

## Lifecycle

- **Create** lazily, when an engagement first needs an operations sandbox (its
  first cleared post-exploitation action), not for every workspace.
- **Bound** by the same engagement runtime the rest of Phantom obeys: scope,
  rules of engagement, request and time budget, and the emergency stop. The stop
  kills the operations container at once (as it already cancels a running tool)
  and blocks the egress proxy.
- **Tear down** when the run ends or the stop is pulled: remove the operations
  container, its network (and proxy/gateway) and — after evidence is captured —
  its volume. "Torn down with the run" is the default, not a manual `reset()`.
- **Resource caps** per engagement from settings (memory, CPU, PIDs), as the
  shared sandbox already caps per container, plus a ceiling on how many
  engagement sandboxes may exist at once.

## How it meets the rest of Phantom

- **Engagement gate.** Unchanged and still first: no sandbox is created, and no
  action runs in one, while the gate refuses (out of scope, outside the window,
  over budget, stopped).
- **Action-class gate** (`app/core/plan/actions.py`, already built). Every
  post-exploitation action maps to a class with an approval tier; the sandbox is
  where a *cleared* action runs. A class that is not granted, or a destructive
  step with no human approval, never reaches the sandbox — the gate blocks it in
  the drive loop first.
- **Audit trail** (`app/core/plan/audit.py`, already built). Each action taken
  in the sandbox is recorded and sealed with the framework's audit chain, with
  its evidence reference. The live, authoritative record is written when the gate
  decides and the action ends (service/driver wiring); `audit.trail` reconstructs
  a run's account from the finished plan. "A complete audit trail" from the exit
  gate is this.
- **Evidence.** Artifacts (a foothold proof, a captured path) are written to the
  per-engagement workspace and digested (`app/core/evidence/digest`), so a claim
  is a kept file, not a say-so — the same rule the driver already enforces for
  agent findings.
- **Parity.** Any new REST route or MCP tool that drives the sandbox is declared
  in `app/mcp/capabilities.py` and regenerated, per the parity convention, so
  `test_parity`/`test_mcp` stay green.

## Safety invariants

| Invariant | How |
|---|---|
| No host filesystem | No bind mounts; only the per-engagement named volume |
| No Docker control | Socket never mounted; tenant cannot reach the daemon |
| Least privilege | `cap_drop: ALL` (minimal adds only where a technique needs it), `no-new-privileges` |
| No reach beyond scope | Default-deny egress; allowlist from the resolved scope; names pinned to resolved addresses |
| Engagements isolated | Per-engagement container, network and volume; no shared state |
| Destructive waits for a human | The action-class gate; the sandbox runs only cleared actions |
| Stop is immediate | Emergency stop kills the container and blocks egress at once |
| Reconstructable | Every action sealed into the audit chain with its evidence |
| Bounded blast radius | Per-engagement memory/CPU/PID caps and a ceiling on concurrent sandboxes |

## Settings

| Variable | Default | |
|---|---|---|
| `PHANTOM_SANDBOX_OPS_ENABLED` | `false` | Whether a run may get an operations sandbox |
| `PHANTOM_SANDBOX_OPS_MAX` | `2` | Most of them open at once |

The image and the memory, CPU and process limits are those of the agent's
sandbox, which has to be on as well.

## Phased plan (small, reviewable steps)

1. **Keying (built).** A container and a volume per run, made and removed
   together, at the emergency stop and with Phantom too; what a crash left is
   removed before the next one opens. No network, and nothing runs in it yet.
2. **Scoped egress — the guard and proxy (built).** `app/runtime/ops_egress.py`:
   a default-deny `CONNECT` proxy whose allow decision is the engagement's own
   `ScopePolicy` — out-of-scope host or port, a name resolving into an excluded
   network, a URL-path-scoped host, the machine Phantom runs on, or a Phantom
   port are all refused, the connection is pinned to the resolved address, and
   nothing goes out while the emergency stop is on. Proven on its own (in-scope
   allowed and relayed, out-of-scope / stop / non-CONNECT refused). What remains
   of this phase (2b) is the Docker side: a per-run `internal` network, pointing
   the container at the proxy, and closing the bridge-gateway route so the proxy
   is the *only* way out.
3. **Operations container.** A per-engagement shell on the scoped network,
   lifecycle tied to the engagement, torn down on end/stop.
4. **Gate + audit wiring.** Route a cleared post-exploitation action through the
   sandbox; write the live audit record when it ends. (service/driver)
5. **Gateway egress (mode B)** where raw-socket techniques are in scope.

Each step is behind `PHANTOM_SANDBOX_OPS_ENABLED`, lands with its own tests, and
carries no offensive capability on its own — those arrive as later M12 items,
each with its own review.

## Decisions

- **Egress.** The proxy first, default-deny. The `nftables` gateway only if a
  technique needs raw sockets.
- **Workspace.** Destroyed with the run. Only evidence that was exported and
  digested is kept, and nothing carries over to the next run.
- **Ownership.** A runtime of its own, `OperationsRuntime`; the agent's sandbox
  stays as it is.
- **Practice range.** Containers on this machine, on a network without a route
  outwards. No real host.
