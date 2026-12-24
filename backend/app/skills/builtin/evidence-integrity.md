---
id: evidence-integrity
name: Evidence integrity
summary: Collect only the evidence a finding needs, keep where it came from, redact secrets and personal data, and never alter what was captured.
category: evidence-integrity
version: 1.0.0
applies_to:
  modules: [findings, history, repeater, comparer, notes, files, reports]
  objects:
    - kind: finding
    - kind: flow
    - kind: repeater_send
    - kind: comparison
    - kind: file
    - kind: report
      status: [draft, in_review]
requires_grants:
  - findings.read
  - http_evidence.read
  - notes.read
compatible_with:
  - findings.read
  - findings.update
  - history.read
  - history.export
  - repeater.read
  - comparer.read
  - annotations.set
  - notes.write
  - files.read
depends_on:
  - id: authorization-and-scope-validation
    version: ^1.0
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: minimum
    check: Does the evidence show the issue with the least data needed, rather than everything the response returned?
  - id: provenance
    check: Is it clear which request produced each piece of evidence, when, from which account and against which host?
  - id: unaltered
    check: Is the captured evidence unchanged, with your explanations added as annotations or notes instead of edits?
  - id: redacted
    check: Are secrets, tokens and personal data redacted in anything shared, with the redaction marked as such?
  - id: third-party
    check: If the evidence contains data of real users or other customers, did you stop collecting, keep the minimum and follow the engagement's rules for it?
  - id: linked
    check: Is every piece of evidence linked from the finding it supports, by reference to the stored object?
  - id: reproducible
    check: Could another person repeat the request from what is recorded, without needing your memory of the session?
---

# Evidence integrity

Evidence is what lets someone who was not there trust a finding. It is
only worth that trust if it is what was actually captured, if its origin
is clear, and if it does not expose more than it has to. Treat captured
traffic as a record: add to it, never rewrite it.

## How to handle evidence

1. **Decide what proves the claim.** Before collecting, write the claim in
   one sentence. The evidence is the smallest set of requests, responses
   and comparisons that supports it: usually a baseline, the proving
   request and the difference between them.
2. **Keep it in the workspace.** Send proving requests from Repeater and keep
   relevant flows in History, so each one has an id, a time and the
   session it came from. Screenshots and exported files go into Files,
   next to the requests they illustrate.
3. **Record provenance.** For each item, note which account and role sent
   it, against which host, and when. Phantom stores much of this on the
   flow; add what it cannot know, such as which test account belongs to
   which person.
4. **Annotate, do not edit.** If a response needs explaining, add an
   annotation or a note. Do not edit captured bytes, trim headers or
   rewrite bodies in the stored record. A modified copy for a report is
   fine, as long as it says it is modified and the original stays.
5. **Redact for sharing.** Before evidence leaves the workspace, replace
   secrets, session tokens and personal data with a visible marker such
   as `[redacted: session token]`. Redact in the copy, not in the stored
   original.
6. **Limit third-party data.** If you reach data that belongs to real
   users or other customers, stop widening the test. Keep one record that
   proves access, note how many records were reachable without
   collecting them, and follow the engagement's rules for reporting it.
7. **Link from the finding.** Reference the flows, sends, comparisons and
   files from the finding, so the evidence travels with it into the
   report.

## Stop and reconsider when

- you are collecting more records to make a finding look bigger;
- an item of evidence has no clear origin, or you are not sure which
  account sent it;
- you are about to change a captured response to make it easier to read;
- a shared copy still contains a live token or someone's personal data;
- the evidence exists only as a screenshot with no request behind it.

## What this skill cannot do

It cannot make weak evidence strong. Careful handling keeps good evidence
trustworthy; whether the evidence proves the claim is a question for
[[skill:finding-validation]].

## Section: Provenance

A complete provenance record answers: which request (by id), sent by
whom and with which account, to which host and path, at what time, and
in which session or tab. When evidence is exported or copied into a
report, keep the id of the original next to it. If the target changed
between captures (a deployment, a configuration change), note it; it
explains differences that would otherwise look like inconsistency.

## Section: Redaction

Redact what would harm someone if the report leaked:

- session cookies, bearer tokens, API keys and signed URLs;
- passwords, even test ones, and password reset links;
- names, email addresses, phone numbers, addresses and identifiers of
  real people;
- internal hostnames or addresses when the report goes outside the
  client.

Keep enough to show the point: the first characters of a token, the
domain of an email address, the field name with its value removed. Mark
each redaction so a reader knows something was there. Redaction changes
a copy; the stored evidence keeps its original form under the workspace's
own protection.

## Section: Data you should not have

Sometimes a test exposes data nobody intended you to see. Keep the
minimum that proves the exposure, do not browse further, do not keep
bulk copies, and write a note saying what you saw and what you removed.
Tell the program or the client through the channel the engagement
names. Later evidence of the fix should show the same request failing,
not more of the data.
