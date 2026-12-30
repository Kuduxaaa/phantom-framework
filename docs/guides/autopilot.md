# Autopilot

Give it a target and, if you like, a goal. It starts a scan with the
[research stage](./scan-research.md) on, waits for the scan to finish,
checks what research found on its own before trusting it, and writes a
[report](./reports.md) from what it proved. One request, one
evidence-backed result.

## What you see

Open **Autopilot** and type an address. A goal is optional: without one it
looks generally; with one ("Focus on auth and IDOR") the research stage
reads it as a lead to chase, not an instruction it must obey literally.
**Approve test requests on its own**, checked by default, lets research
approve its own data-changing test requests; unchecked, each one instead
waits for a yes in the scan's [Research tab](./scan-research.md) — the run
itself still needs no attention either way.

Starting a run resolves or creates a [target](./workspace.md) from the
address, then shows its page: the goal, a running/paused indicator, and a
timeline of what it has done so far. While a run is going, its goal can be
changed — **Change**, or **Set a goal** if it started without one — without
stopping it: the new text is told to the research as soon as it is
reachable, the page says "Telling the research…" until that happens, and
the eventual report's Limitations section carries the latest goal, not the
one the run started with.

- Started a scan of the target.
- How many findings were proven and how many stayed unconfirmed, once the
  scan ends.
- Wrote the report, with its number.

A run can be paused, resumed or stopped like a [scan](./scans.md). Once it
finishes you can open the scan, open the report, or delete the run; a run
still active cannot be deleted.

## How it works

1. **Scan.** A scan starts on the target with every engine on and the
   research stage on. `config.research.unattended` is set from the run's own
   toggle: on (the default) it approves its own data-changing test requests;
   off, each one waits for a yes in the scan's Research tab, the same choice
   a hand-started scan has. If the model needed for research is not
   connected, the run scans without it rather than fail outright.
   `session_profile_id` signs the scan in as a
   [saved test account](./session-profiles.md), and `headers` replaces the
   extra headers of the scan defaults. Both are checked and
   used exactly as for a scan; the timeline names the account and the
   headers, never their values.
2. **Verify.** When the scan ends, every finding it produced is checked
   against its own status and confidence, the same bar a human reviewer
   would use: a finding dropped, marked a false positive or still merely
   suspected does not count as proven. Everything else does.
3. **Report.** A [pentest report](./reports.md) is built from the proven
   findings. Its Limitations section is extended with the goal the run was
   given, how many findings it proved, and a capped list of what stayed
   unconfirmed — so a leftover suspicion is never silently dropped, only
   kept out of the parts of the report meant to be acted on.
4. **Done.** A report is always written, even with nothing proven: its
   Limitations section then says so plainly instead of claiming a result,
   so a run that found nothing still ends in a reviewable document, not
   silence.

## What it cannot do

Everything a scan cannot do, an autopilot run cannot do either: it never
leaves the target's scope, never bypasses the engagement rules or a daily
request budget, and stops at once if the emergency stop is used — which
cancels every running autopilot task along with scans and recon. A run
cannot widen its own scope or grant itself a permission it was not given.

The run itself — scanning, verifying and reporting — always proceeds
without attention; only its research's own test requests can be made to
wait for a yes, and that choice is fixed for the whole run — unlike the
goal, the approval mode cannot be changed once it has started; stop it and
start a new run instead for that. It also has no code context yet: it
tests the live application in front of it, not a source tree.

## REST

| Route | Does |
|---|---|
| `GET /api/v1/autopilot-runs` | List runs, optionally `?target_id=` |
| `POST /api/v1/autopilot-runs` | Start one: `{ "target_id", "url"?, "goal"?, "unattended"?, "session_profile_id"?, "headers"? }` (`unattended` defaults to `true`) |
| `GET /api/v1/autopilot-runs/{id}` | One run |
| `POST .../{id}/goal` | Redirect it: `{ "goal"? }`; only while running or paused |
| `POST .../{id}/pause`, `.../resume`, `.../stop` | Change its state |
| `DELETE /api/v1/autopilot-runs/{id}` | Only once it has finished |

`autopilot.updated` and `autopilot.deleted` announce changes.

## MCP

| Tool | REST equivalent |
|---|---|
| `autopilot_start` | `POST /autopilot-runs` |
| `autopilot_list`, `autopilot_get` | `GET /autopilot-runs`, `GET .../{id}` |
| `autopilot_redirect` | `POST .../{id}/goal` |
| `autopilot_pause`, `autopilot_resume`, `autopilot_stop` | `.../pause`, `.../resume`, `.../stop` |
| `autopilot_delete` | `DELETE /autopilot-runs/{id}` |

`autopilot_start`, `autopilot_redirect`, `autopilot_pause`,
`autopilot_resume` and `autopilot_stop` need `testing.execute`;
`autopilot_list` and `autopilot_get` need `engagement.read`;
`autopilot_delete` needs `testing.delete`. A run started by an agent
carries that in its history and on its page.
