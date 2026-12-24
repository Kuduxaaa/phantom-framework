---
id: remediation-guidance
name: Remediation guidance
summary: Write remediation that fixes the root cause for the stack you observed, says how to verify the fix, and separates temporary mitigation from the real change.
category: remediation
version: 1.0.0
applies_to:
  modules: [findings, reports]
  objects:
    - kind: finding
      status: [validated, reported, accepted]
    - kind: report
      status: [draft, in_review]
    - kind: report_section
requires_context:
  - kind: finding
requires_grants:
  - findings.read
  - findings.update
  - reports.read
  - reports.update
compatible_with:
  - findings.read
  - findings.update
  - assets.read
  - files.read
  - report.read
  - report.draft
depends_on:
  - id: finding-validation
    version: ^1.0
  - id: severity-assessment
    version: ^1.0
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: root-cause
    check: Does the advice change the cause of the issue, not only block the input you happened to use?
  - id: specific
    check: Is it written for the language, framework and component you actually observed, not a generic list?
  - id: located
    check: Does it name where the change belongs (the handler, the shared layer, the configuration), as far as you know it?
  - id: testable
    check: Could the owner tell, from the advice alone, whether a change satisfies it?
  - id: verify
    check: Does it say how to verify the fix, including the request that should now fail?
  - id: depth
    check: Are supporting controls listed separately from the main fix, and marked as additional rather than required?
  - id: mitigation
    check: If a temporary mitigation is offered, is it labelled temporary, with its limits stated?
  - id: scoped
    check: Is the advice limited to what the finding supports, without broad recommendations the evidence does not justify?
---

# Remediation guidance

A finding is finished when the owner knows what to change. Good
remediation advice is specific to what you saw, aims at the reason the
issue exists, and tells the owner how to check that the change worked.
Advice that only blocks your test input invites a variant next month;
advice that lists every security practice gets ignored.

## How to write remediation

1. **Restate the root cause.** Take it from the validated finding: which
   check is missing or wrong, and where. The fix is the opposite of that
   sentence.
2. **Describe the change.** Say what should happen instead, in terms of
   the observed stack: "the download handler should load the invoice
   through the current customer's account", not "validate input". Name
   the location if you know it, from traffic or from files in the workspace.
3. **Fix the class, not the payload.** Prefer changes that remove the
   whole class of input problem (parameterised queries, output encoding
   by context, server-side ownership checks) over filters for particular
   characters or strings.
4. **Add depth separately.** List supporting controls (stricter defaults,
   least privilege, monitoring) under their own heading, as additions to
   the fix, not substitutes for it.
5. **Offer a mitigation if it helps.** When the fix will take time,
   describe a temporary measure, what it covers and what it leaves open.
6. **Say how to verify.** Give the request that proves the issue, what
   the response should be after the fix, and which variants to retest.
   This becomes the input for [[skill:regression-verification]].
7. **Keep it in proportion.** Match the length and urgency of the advice
   to the severity ([[skill:severity-assessment]]). A low-rated finding
   needs a short paragraph.

## Stop and reconsider when

- the advice would work only against the exact payload in your evidence;
- you are recommending a product, a rewrite or a process change the
  finding does not justify;
- you are guessing at code you have not seen and presenting it as fact;
- the fix you describe would break the feature for its legitimate users;
- the verification step cannot be performed by the owner.

## What this skill cannot do

It cannot see the owner's constraints: release cycles, shared code,
other teams' dependencies. Write the best fix you can support, mark what
you assumed, and leave room for the owner to choose an equivalent change.

## Section: Root cause over payload

Ask what the code trusted that it should not have. Typical answers and
their fixes:

- trusted an id from the client: look the object up through the
  caller's own permissions;
- trusted a string in a query or command: pass it as data, never as part
  of the statement;
- trusted content in a page: encode it for the exact context it is
  written into;
- trusted a redirect or fetch target: compare it against a fixed list of
  allowed destinations.

A filter on characters is a mitigation at best. Say so when you mention
one.

## Section: Verifying the fix

A verification block that the owner can use:

- the proving request, referenced from the finding, with secrets removed;
- the expected response after the fix (status, and what the body should
  no longer contain);
- the variants to retest, each with its own request;
- a request that should still succeed, so the fix does not break the
  legitimate use.

Keep the block on the finding so a retest in Repeater can follow it
step by step.

## Section: Temporary mitigations

A mitigation reduces exposure while the fix is built: disabling a
feature, restricting a route to internal networks, rotating an exposed
credential, tightening a rule in front of the application. Label each
one as temporary, state what it does not cover, and keep the root cause
fix as the recommendation. Remove mitigations from the advice once the
fix is verified, so the report does not suggest they are still needed.
