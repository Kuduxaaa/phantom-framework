---
id: authenticated-and-access-control-testing
name: Authenticated and access-control testing
summary: Test authenticated endpoints, IDOR/BOLA, privilege escalation and state-changing flows by replaying captured sessions, without ever handling the raw credentials.
category: authorization-and-scope
version: 1.0.0
applies_to:
  modules: [proxy, history, repeater, intruder, findings, agent, scans]
  objects:
    - kind: flow
    - kind: repeater_send
    - kind: finding
    - kind: target
requires_grants:
  - engagement.read
  - http_evidence.read
compatible_with:
  - history.read
  - repeater.send
  - findings.read
  - findings.update
  - notes.write
  - workspace.scope
depends_on:
  - id: authorization-and-scope-validation
    version: ^1.0
config:
  engagement:
    type: enum
    values: [bug-bounty, pentest, audit]
    default: pentest
    description: Changes how far to push state-changing requests and how much proof of impact a finding needs.
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: session-captured
    check: Is there at least one captured authenticated request per account in History, so a real session exists to replay?
  - id: replay-not-forge
    check: Are you replaying captured requests with from_flow_id rather than building tokens or cookies by hand?
  - id: baseline-owner
    check: Do you have the owner's own response as a baseline before you resend the request as another account?
  - id: object-varied
    check: For IDOR/BOLA, did you change only the object identifier and keep everything else, including the session, the same?
  - id: unauth-control
    check: Did you also send the request with no session, to tell a broken access control from a public resource?
  - id: state-change-authorized
    check: For POST/PUT/PATCH/DELETE, does the engagement allow active testing, and is the request within scope and rate?
  - id: evidence-linked
    check: Is each result tied to the flows that prove it (owner, other account, signed out), so the finding stands on evidence?
---

# Authenticated and access-control testing

Most of the interesting bugs on a real application live behind the login.
The mistake is to treat the credential as something you must hold to get
there. You do not. Phantom captures real sessions and restores them for
you when you resend a request, so you test authenticated behaviour without
ever reading, copying or rebuilding a token or a cookie. Do not forge
`Authorization` headers, mint JWTs, or guess session values: a hand-built
token is almost always wrong, and the attempt wastes the session. Replay
the real request instead.

## The session you already have

Every request Phantom captures carries its session. In History the
credential is shown masked, which is correct: you should not need to see
it. To use it, resend the captured request with the Repeater and name the
flow it came from:

- Read the captured authenticated request with the history tools; note its
  flow id.
- Resend it with `flow_replay`, passing `from_flow_id` set to that flow.
  The masked header values and an unchanged masked body are replaced with
  the stored originals before the request goes out. The session is sent as
  captured; you never handle it.
- Change whatever the test needs — the path, a query value, a body field —
  and leave the rest alone. Only values you edit change; everything you
  leave masked is restored.

If there is no captured session for an account yet, get one first: drive
the login through the browser, or save a login recipe, so an authenticated
request lands in History. A saved account (a session profile) lets the
access-check tools resend a selection as that account for you.

## Broken object-level access (IDOR / BOLA)

The pattern is always the same: take a request the owner is allowed to
make and send it, unchanged except for the identifier, as someone who
should not be allowed.

1. Capture the owner fetching their own object, for example
   `GET /api/orders/1001`. Keep its response as the baseline.
2. With a second account's captured session, replay that request with
   `from_flow_id` set to the second account's flow, changing only the
   identifier to the owner's (`/api/orders/1001`). The second account's
   session is restored; the object is the owner's.
3. Compare. If the second account gets the owner's data, that is a broken
   access control. If it is refused, the control holds.
4. Replay the same request with no session at all (no `from_flow_id`,
   authentication header removed) to separate a real access control from a
   resource that was public anyway.

Vary identifiers methodically rather than at random: sequential ids,
other accounts' ids you have seen, and format changes (numeric to UUID and
back). The Intruder drives the same request across a list of identifiers
when there are many.

## Privilege escalation and function-level access

Replay an administrative or privileged request as an ordinary account's
session. A low-privilege user reaching an admin-only function
(`POST /admin/users`, `DELETE /api/projects/{id}`) is function-level
access broken. Keep the ordinary session, point at the privileged
function, and read whether it is refused.

## State-changing requests

POST, PUT, PATCH and DELETE change data, so they are an active-testing
choice the user makes, not a default. When the engagement allows active
testing and the host is in scope:

- Replay the captured state-changing request with `from_flow_id` so it
  goes out under the right session.
- Prefer the smallest change that proves the point. On a bug-bounty or a
  careful pentest, read-back after a write rather than repeating a
  destructive call, and never delete data you cannot restore on the
  target.

The read-only access-check tools send only GET and HEAD and, for an agent,
refuse unsafe methods by design. That is not a wall: to test a
state-changing request as a given account, replay it yourself with
`flow_replay` and `from_flow_id` and compare the answers, exactly as
above.

## What the evidence has to show

A broken-access finding rests on three flows: the owner getting the
object, the other account getting it too, and (where it matters) the
signed-out request. Cite all three. State plainly which account saw what,
and mark as unverified anything you inferred but did not resend. A single
response out of context does not prove access control is broken; the
comparison does.
