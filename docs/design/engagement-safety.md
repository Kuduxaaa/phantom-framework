# Design: Engagement safety and authorization

Status: **available** (roadmap M0, POLICY): slices A, B and C, described
for users in `docs/guides/workspace.md`.

Phantom sends traffic to systems the researcher does not own. Every
request it originates must be one the researcher is authorised to send,
now, under the rules of this engagement, and the researcher must be able
to stop everything at once. Today each sender checks the workspace scope on
its own; this design gives them one gate.

## Terms

- **Passive work** reads what already exists or what the researcher's
  own browser sends: capture through the proxy, inspection, notes,
  findings, reports. It never originates traffic.
- **Active work** originates traffic to a target: scans, Repeater sends,
  replays, Intruder attacks, and agent or provider tool calls that do any
  of these.
- **Scope membership** says whether a destination belongs to the
  engagement. **Testing authorization** says whether active work may be
  sent to it now. **Bounty eligibility** says whether a finding there
  could be rewarded. **Discovery** only records that an asset exists.
  The four are separate: discovering an asset or importing traffic never
  makes it testable.

## The gate

One service, `EngagementGate.authorize(workspace, destination, operation,
actor)`, called by every sender before it sends (scan start and every
engine request, Repeater, replay, Intruder per request, agent tools
through the same services). It refuses, in this order:

1. **Emergency stop** is on (slice A).
2. The workspace does not allow **active testing** (slice B).
3. Outside the workspace's **test windows** (slice B).
4. The workspace's **request budget** for the day is spent (slice B).
5. The destination is **out of scope**: an exclusion matches, no
   inclusion matches, or the inclusion has expired or is not yet in
   effect (slice C). Redirect hops and newly resolved addresses are
   checked again (slice C).

Decisions are recorded (slice B): every refusal, and every allowed job
(a scan, a Repeater send, a replay, an attack start), with the actor
(user, agent id), the operation, the destination host, the policy
version of the workspace (incremented on every scope or rule change) and
the outcome. Engine requests inside an allowed scan are counted, not
recorded one by one.

## Slice A: emergency stop (available)

- `POST /system/halt {reason}` and `POST /system/resume` (user only;
  agents can neither stop nor resume, and the request guard keeps them
  away from these routes anyway). `GET /system/halt` returns the state.
- Stopping, at once: the turns of an operation plan a model carries out
  are ended (their objectives are blocked with the reason), running and
  queued scans are cancelled, running
  Intruder attacks are paused at their place (resumable after Resume),
  Repeater sends in flight are cancelled. Proxy capture and Intercept go
  on: they carry the researcher's own browser traffic.
- While stopped, every active entry point refuses with
  `409 engagement_halted`: scan start, the scan workers (a queued scan is
  cancelled instead of run), attack start and resume, Repeater send and
  replay, whoever asks.
- The state survives a restart (`app_settings`, `safety.halt`) and is
  announced as `safety.halt` on the realtime channel.
- Interface: Stop all active work in the command palette; while stopped,
  a banner on every page with the time, the reason and Resume, and a
  warning in Diagnostics. No keyboard shortcut, so it is never pressed
  by accident while typing.

## Slice B: engagement rules and the decision log (available)

- Per workspace: `active_testing` (on by default for existing workspaces, so
  nothing changes on upgrade), test windows (days of the week and hours
  in a time zone, optionally dates), a daily request budget, all
  versioned with the scope.
- Table `authorization_decisions` (workspace, time, actor, agent id,
  operation, host, policy version, outcome, reason); kept like Bridge
  events, newest N.
- Attacks and scans record the agent that started them; revoking a
  token pauses that agent's running attacks and cancels its scans, on
  top of the Bridge work it already withdraws.
- An agent may narrow a scope but never widen it (adding an inclusion or
  lifting an exclusion is refused), and a workspace an agent creates starts
  with active testing off: discovery never turns into authorization.
- Rule changes apply to jobs that start after them; a running job keeps
  the rules it started with, apart from the emergency stop.

## Slice C: typed scope entries (available)

- Table `scope_entries` holds the record (migration `c3e7a1d5f9b2`
  converts every workspace's rules, keeping invalid exclusions as
  exclusions); `workspaces.scope_rules` stays the scope in effect: kind
  (`host`, `wildcard`, `url_prefix`, `ip`, `cidr`, `app_id`, `other`),
  value as written and normalized, include or exclude, bounty
  eligibility (`eligible`, `ineligible`, `unknown`), the provider's rule
  text, source (`manual`, `import:<platform>`), effective from and until.
- `url_prefix` entries are matched against scheme, host, port and path
  prefix; `app_id` and `other` never authorise network traffic.
- An entry starting or passing its end date recomputes the scope in
  effect (checked every ten minutes), bumps the policy version and is
  announced as `scope.expired`; running attacks re-read the scope, and
  every request is checked against the scope in effect.
- Resolved addresses are checked against excluded IP and CIDR entries
  before a connection is made.
