# Access check

The Access check sends chosen requests again as every account you keep and
once signed out, compares each answer with the owner's, and shows a matrix:
requests down, accounts across, each cell saying plainly **Same data**,
**Different**, **Refused** or **Failed**. Broken access control — an
ordinary account reading another customer's invoice, an administration page
left open, data served to nobody signed in — is the most paid bug class and
is still tested by hand. This tests it for you, and puts the few rows that
matter first.

Everything it sends goes through the same gates as every active tool: the
workspace scope, the engagement rules, the rate limit and the emergency stop.
By default only safe methods (GET, HEAD) are sent; the requests that change
data are an explicit choice.

## What it does

From a selection of history requests the check:

1. leaves out what cannot be tested — sign-out addresses (they would end
   the sessions it needs), page assets, WebSocket sessions, requests whose
   body was only partly captured, requests the server answered with an
   error of the request itself (such as 404), duplicates, and anything out
   of scope;
2. for each remaining request, sends it again as its **owner** (a fresh
   baseline), then as every other account and signed out, with each
   account's own sign-in put in and the captured one taken out. A header
   the scan adds to every request (for a gateway, say) stays in; one named
   like a login, such as `X-Gateway-Token`, stays only when the owner is
   refused without it and the header alone opens nothing. A header that
   belongs to one user but works only together with a session looks the same
   and goes out with the other accounts too: put such a header in that
   user's account, not in the scan;
3. compares every answer with the owner's and writes a verdict per cell;
4. reads the whole row and gives it a state (below), the rows that reached
   another account's data first.

Every request it sends is recorded in the HTTP history, labelled with the
account it was sent as, so the evidence is always there to open.

## Accounts

The accounts are your [test accounts](session-profiles.md) (session
profiles) and, always, signed out. Mark an account that is allowed to see
everything, such as an administrator, as **may see everything**: what it
gets is never reported. With no account saved yet, the first one is added
right on the setup screen — paste a `Cookie` or `Authorization` header from
a captured request, or pick a session you signed in with in the
[research browser](research-browser.md) — instead of going to Settings.

The **owner** of a request is the account it was captured with. The check
recognises it by comparing credentials; when a request does not show one,
the run's "Captured as" setting names it. The owner's own answer is the
baseline every other account is compared with.

## The verdict

A false alarm kills a tool like this, so the comparison is careful:

- **Refused** — a 4xx, a redirect to a sign-in page, a 200 that is a
  sign-in form, or a 200 whose body says access was denied.
- **Same data** — the owner's answer. Every field that names an object or a
  person agrees, and nearly all of what the answer says agrees too. Parts
  that change by themselves (timestamps, request ids, CSRF tokens, and
  whatever differs between two of the owner's own answers) are ignored.
- **Different** — another answer, usually the account's own data.
- **Failed** — nothing to compare: a network error, a 5xx, a rate limit.

A page that everybody including signed-out gets is **public**, not a
finding.

## Row states

| State | Meaning |
|---|---|
| **Exposed** | An account got data that is the owner's. |
| **Open** | Personal data is served without signing in. |
| **Generic** | Accounts got the same answer, but nothing in it points to an owner. |
| **Could not compare** | The owner's own answer could not be obtained, or nobody was recognised as the owner and only one account got the data: it may be the owner itself. |
| **Only the owner** | Nobody else got it. |
| **Public** | Everybody gets it, signed out too. |
| **Allowed** | You marked this address as fine. |

A cell opens the two answers side by side in the [Comparer](comparer.md),
with the differences. On an exposed or open row, **Record finding** writes a
finding with both requests as evidence and a title drawn from the facts —
the account's name and role, the method and the path — so the report is
ready. **Fine, this is allowed** marks the address (method and path
pattern) as expected, and reruns stay quiet about it.

## Running again

A check is kept and can be **run again** after a fix, as the same requests
and accounts. A rerun says what changed since last time: **fixed**, **new**,
or **still** open.

## Model

**Access check** (`access_checks`, cascades from the workspace)

| Field | Notes |
|---|---|
| `name` | Up to 200 characters. |
| `status` | `running`, then `completed`, `cancelled`, `stopped` or `failed`. |
| `actor` | `user` (REST) or `agent` (MCP). |
| `accounts` | The accounts as they were: key, name, role, warning. Never their values. |
| `options` | `unsafe`, `rate`, `owner`, `trusted`. |
| `skipped` | What was left out, by reason and count. |
| `counts` | Its rows by state. |
| `previous_id` | The check this one repeats, for what changed. |

**Row** (`access_rows`, cascades from the check) holds the request, the
account it was captured with, the facts of the owner's answer, and a cell
per account (`verdict`, `reason`, `status`, `similarity`, the recorded flow
id). **Expectation** (`access_expectations`) is a method, host and path
pattern you marked as fine for everybody.

Rows point at flows by id only, like a comparison; deleting or pruning
history never touches a check. Migration: `b3d7f1a9c5e4_access_checks`
(after `a7c3e9f1b5d2`), additive.

## For the agent

With the right permission the agent can run a check and read the matrix
through the capability registry:

- `access_check_preview` — what a selection comes to before anything is sent.
- `access_check_run` — run a check (safe methods only).
- `access_check_list`, `access_check_get` — the checks and one check's rows.
- `access_check_cancel` — stop a running check.
- `access_check_finding` — record a finding from a row.

Running a check needs the testing grant. An agent cannot include the
requests that change data: that stays a choice you make, like active
testing elsewhere ([agent approvals](agent-approvals.md)). Accounts are
never created or changed by an agent. Paths and secrets are masked exactly
as they are everywhere else the agent reads.

## Entry points

- A History row's menu, or a selection's, and the history toolbar menu
  (every request the filter matches, capped).
- Repeater's **⋯** (the last send).
- Its own tool in the Proxy sidebar, next to Intruder.
