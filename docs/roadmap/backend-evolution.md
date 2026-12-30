# Backend evolution

Engineering summary of the branch `feat/backend-evolution`
(30 December 2026): a review of the backend for correctness, reliability,
performance and structure, and what was changed because of it. The branch is
not merged into `main`.

## Fixed

### Proxy

- Bodies in an HTTPS tunnel are relayed with backpressure and in blocks, so a
  slow side no longer fills memory. A server may refuse an upload before
  reading it, and an exchange that breaks off is still recorded.
- A malformed or cut request body never leaves the connection reusable. What
  followed it was relayed as a request of its own, so the proxy and the server
  could disagree on where a request ends.
- HTTP/2 streams that are given up, or refused by the scope, return their flow
  control window. Before, a few of them stalled the whole connection.
- WebSocket frames being written while the proxy stops are kept.
- TLS exceptions match internationalised hosts.

### Scans, attacks and other jobs

- Background loops run under a supervisor: one that dies is started again, and
  one broken component no longer keeps the others from starting or stopping.
- An attack whose results cannot be stored pauses at the first missing result,
  also when the database is unreachable, so resuming fills every gap.
- The scan of a remote worker that went silent ends by itself, one broken
  schedule no longer stops the rest, and a run that cannot start says so.
- One undeliverable webhook no longer blocks the queue.

### Nothing twice, nothing lost

- An approval is spent once, a Repeater tab that is sending does not send
  again, a resumed workflow repeats no step, and of two plan changes made at
  the same moment the second is refused.
- Retention never prunes the evidence of a finding. Backups include plugins,
  and a damaged archive is refused with a reason.

### Interfaces and security

- Every REST failure has the same shape, also wrong hosts, dates out of range
  and internal errors. Every failed MCP call is audited.
- Values of a statement no longer appear in database errors and logs.
- With an access token set, agents reach MCP and the Bridge with their own
  token. No other route accepts it.

## Architecture

| Change | Reason |
| --- | --- |
| `app/core/background.py`: `Supervisor` and `every` | Each loop had its own, different answer to an exception |
| `app/core/clock.py` | The same time helpers were copied across services |
| `app/services/guards.py`, `SettingService.export_redacts` | One user-only guard and one decision on redacted exports |
| Workstation checks, redaction restore and OSV lookups moved to `app/core` | Core and services imported them from the layer above |
| `tests/test_layers.py` | Keeps core free of services, API and MCP from now on |

Eighteen definitions nothing used were removed after checking every reference.

There is no new product feature. The new parts are the supervisor, the
background job that ends silent scans and the recording of broken exchanges.

## Measured

SQLite on one Windows machine, before and after the change:

| Operation | Before | After |
| --- | --- | --- |
| Delete 100 of 4000 findings | 20.2 s | 0.012 s |
| History page, 200 flows with 200 KB bodies | 41 MB, 48–71 ms | 0.6 MB, 7–13 ms |
| Select 1000 flows for an access sweep | 205 MB, 234–286 ms | 3 MB, 30 ms |

## Verification

- The full suite on commit `50f46921`: 3245 passed, 5 skipped, 1 failed. The
  failure was a race in `test_autopilot.py`: it paused a run before its scan
  had left the queue. The test now waits for the scan, and it passes. The suite
  was not run as a whole again after that change to one test.
- The tests of the fixes were run against the code before each fix, and fail
  there.
- `scripts.parity --check`, `scripts.api_types --check` and `alembic heads`
  (one head) pass. The new migration was applied, reverted and applied again on
  an empty SQLite database.
- Not run: PostgreSQL, the documentation build, and a real browser or target.

## Merging

- The branch adds the migration `b7e4d2c9a1f6` after `b2c3d4e5f6a7`. If `main`
  gains another migration first, one of the two has to be chained again;
  `alembic heads` must print one.
- The interface types were regenerated. Error codes that changed are listed in
  [API conventions](../reference/api-conventions.md).

## Open

### Needs a decision

- `Authorization: Bearer` with the access token is refused on routes reserved
  for the user. The code does so on purpose, but a script of the user cannot
  call them.
- Repeater, replay and attack requests have limits per step and no deadline for
  the whole exchange, so a server that sends a byte now and then holds one for
  a long time.

### Operation plans

Found while reviewing the changes arriving on `main`; nothing in the
application starts these functions yet. All three are now fixed, each with a
test.

- ~~`header_scan` and `access_probe` report `no_finding` for an objective they
  have no input for, so untested work reads as tested and clean.~~ Fixed: an
  objective with no input now raises `MissingInput`, and the dispatcher blocks
  it (an open, non-final status) with the reason instead of completing it, so a
  coverage gap reads as a gap, not as tested-and-clean. `sqli_error_probe`
  carried the same bug and is fixed too; `detector_probe` delegates the verdict
  to its caller, whose contract is now explicit — `None` is a checked-clean
  result, a raise is "nothing to check". `assess` surfaces the block reason as
  a blocker.
- ~~`drive_async` lets the exception of one executor through: the objective
  stays active and the others in flight are left running unobserved.~~ Fixed:
  `drive_async` reads each task's exception and blocks that objective with the
  error, still awaiting the rest; `drive` does the same, so one bad executor
  blocks its objective rather than abandoning the run.
- ~~`attack_paths` stops at `MAX_PATHS` before it sorts, so the longest chain,
  and the severity that follows from it, can be missed.~~ Fixed: enumeration is
  bounded by a separate, far larger `ENUMERATION_LIMIT`, and the result is
  sorted longest-first before the `MAX_PATHS` cap, so the longest chains (and
  the composite severity they carry) survive the bound.

### Next steps

1. ~~Fix the three points above before an executor is wired to real targets.~~
   Done — see the three fixed points above.
2. Run the suite against PostgreSQL. The refusal of values it cannot store was
   checked on SQLite only.
3. Split `ScanRunner._run_claimed`, about 340 lines, in a change of its own.
4. Research limits its test material before it filters it, so relevant material
   can be left out. It belongs with the ongoing research work.
5. Move what services take from `app/runtime` (`flows.py`) below both.
