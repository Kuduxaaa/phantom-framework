---
id: regression-verification
name: Regression verification
summary: Check that a reported fix really closes the issue by replaying the original proof, testing variants within scope and recording the result on the finding.
category: regression-verification
version: 1.0.0
applies_to:
  modules: [findings, history, repeater, comparer, notes]
  objects:
    - kind: finding
      status: [reported, accepted, resolved]
    - kind: flow
    - kind: repeater_send
    - kind: comparison
requires_context:
  - kind: finding
requires_grants:
  - findings.read
  - findings.update
  - http_evidence.read
  - testing.execute
compatible_with:
  - findings.read
  - findings.update
  - history.read
  - flow.replay
  - repeater.send
  - comparer.diff
  - notes.write
depends_on:
  - id: finding-validation
    version: ^1.0
  - id: authorization-and-scope-validation
    version: ^1.0
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: still-authorized
    check: Is the asset still in scope and the engagement still active on the day you retest?
  - id: original-evidence
    check: Do you have the original proving requests, responses and comparison linked from the finding?
  - id: fixed-version
    check: Do you know which version, build or deployment date is supposed to contain the fix?
  - id: replayed
    check: Did you replay the original proving requests with fresh sessions and keep the new responses?
  - id: compared
    check: Did you compare each new response with the original evidence in the Comparer, body and server state included?
  - id: variants
    check: Did you test reasonable variants of the original input and route, within scope, to see whether the fix is narrow?
  - id: not-moved
    check: Did you check neighbouring endpoints, roles and methods so the issue has not simply moved somewhere else?
  - id: recorded
    check: Is the result recorded on the finding as resolved or reopened, with the retest date, the version tested and the evidence linked?
---

# Regression verification

A fix is a claim, and a retest is how you check it. The proof you kept
when you validated the finding is the starting point: send it again
against the fixed version, compare what comes back with what came back
before, and then look a little further to see whether the fix covers the
cause or only the exact request you reported.

## How to verify a fix

1. **Confirm you may still test.** Engagements end and scope changes.
   Check the workspace scope and the authorization dates before the first
   request ([[skill:authorization-and-scope-validation]]).
2. **Gather the original proof.** Open the finding and collect the
   baseline, the proving flows and the comparison that showed the
   difference. If any of it is missing, note the gap before you start.
3. **Pin the version.** Write down the version, build or deployment date
   the owner says contains the fix, and how you confirmed you are talking
   to it. A retest against an old deployment proves nothing.
4. **Replay the proof.** Replay the original flows from History or resend
   them from Repeater with fresh sessions and accounts. Keep every new
   response in the workspace.
5. **Compare with the original.** Open the old and new responses side by
   side in the Comparer. A changed status code alone is not a fix; look
   at the body and at the server state the issue affected.
6. **Probe the edges of the fix.** Try a small set of variants of the
   original input, encoding and route, as described in the sections
   below. Stay inside scope and inside the techniques you are allowed.
7. **Record the result.** Set the finding to resolved or reopen it, and
   write the date, the version tested, the requests used and what you
   observed. Link the new flows and comparisons.

## Stop and reconsider when

- the original request now fails for an unrelated reason, such as an
  expired token or a renamed field;
- you cannot tell which version answered your requests;
- the response changed but the server state the issue touched did not;
- a variant needs a technique or a host the authorization does not cover.

## What this skill cannot do

A retest shows that the cases you tried no longer reproduce on the
version you tested. It does not prove the cause is gone everywhere, and
it is not a code review. Say which cases you covered and which you did
not.

## Section: Testing variants of a fix

Fixes are often written against the reported request rather than the
cause. Useful variants stay close to the original:

- the same parameter in another location (query, body, header, path);
- a different content type or encoding for the same value;
- the same action through another method or an older API version;
- the same object accessed by another role or another tenant's account
  you were given;
- the same input through a second feature that uses the same backend.

Keep the set small and deliberate. Each variant is a request in the
workspace with a short note on why you tried it.

## Section: When the issue moved

A fix can block the reported path while leaving the cause in place, for
example by filtering one value, hiding a field in one view or adding a
check to one endpoint. Signs of a moved issue:

- the original request is rejected, but a near variant succeeds;
- the data no longer appears in one response but appears in another;
- the check is enforced in the interface but not in the request behind
  it.

When this happens, reopen the original finding rather than opening a new
one, unless the new path is clearly a separate cause. Link both sets of
evidence so the owner sees the full picture.

## Section: Recording the retest

A retest note on the finding usually contains:

- the retest date and the version or build tested;
- the original proving requests and the new ones, referenced by id;
- the comparisons that show what changed;
- the variants tried and their results;
- the verdict, resolved or reopened, and what remains untested.

Keep earlier retests in the finding's history. A finding that was fixed,
reopened and fixed again tells the owner something about the cause.
