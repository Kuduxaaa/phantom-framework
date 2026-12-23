---
id: defensive-appsec
name: Defensive application security
summary: Know what each common web control is meant to guarantee, so you can recognise one that is missing or misapplied and explain the right defense.
category: defensive-appsec
version: 1.0.0
applies_to:
  modules: [findings, history, repeater, proxy, reports, notes]
  objects:
    - kind: finding
    - kind: flow
    - kind: repeater_send
    - kind: report_section
requires_grants:
  - http_evidence.read
  - findings.read
compatible_with:
  - history.read
  - repeater.read
  - findings.read
  - findings.update
  - notes.write
  - report.draft
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: control-named
    check: Can you name the control that should have prevented the behaviour you observed?
  - id: guarantee
    check: Can you state, in one sentence, what that control is supposed to guarantee?
  - id: where-enforced
    check: Do you know where the control must be enforced (server, client, edge) and where it was or was not?
  - id: missing-or-misapplied
    check: Is it clear whether the control is missing entirely, present but bypassable, or applied in the wrong place?
  - id: evidence
    check: Do the linked flows show the gap, rather than an assumption about how the server is built?
  - id: defense
    check: Is the recommended defense specific to this application and enforced on the server where it matters?
  - id: compensating
    check: Have you noted other controls that limit the impact, so the explanation stays honest?
---

# Defensive application security

A finding is clearest when it names the control that failed. To do that
you need to know what each control is meant to guarantee, where it must
live and what a correct implementation looks like. This skill is that
reference, written from the defender's side, for reasoning about
evidence and explaining the fix.

## How to reason about a control

1. **Name the guarantee.** Start from the property the application should
   hold: "only the owner of an order can read it", "a state change comes
   from the user's own page". The control exists to keep that property.
2. **Locate the enforcement point.** Most guarantees must be enforced on
   the server, on every request. Checks only in the client or only at the
   edge are conveniences, not controls.
3. **Read the evidence.** In History and Repeater, find the requests where
   the guarantee should have been checked. Compare an allowed and a
   denied case in the Comparer to see whether a check happens at all.
   Try the same request with a second account or role you were given,
   so the difference is between identities and not between inputs.
4. **Classify the gap.** The control is missing, present but incomplete
   (one endpoint, one method, one role), or applied at the wrong layer.
   Each leads to a different recommendation.
5. **Explain the defense.** State the correct control for this
   application in plain terms, where it belongs and how the team can
   check it works. [[skill:remediation-guidance]] covers the wording.
6. **Note compensating controls.** Rate limits, monitoring or
   re-authentication may limit the impact; record them for
   [[skill:severity-assessment]].

## Stop and reconsider when

- you are describing a control from memory, not from the evidence;
- a header or setting is absent but nothing it protects is exposed;
- the gap only appears with privileges your test account should not have;
- the recommendation is generic and would fit any application.

## What this skill cannot do

It explains what controls should do. It does not prove a control is
missing; the evidence and [[skill:finding-validation]] do. Some controls,
such as logging, are invisible from outside, and a claim about them needs
the client's confirmation.

## Section: Identity, sessions and access control

- **Authentication** proves who the caller is. Credentials and recovery
  flows should resist guessing, reveal nothing about which accounts
  exist, and require the current credential before sensitive changes.
- **Sessions** carry that proof. Session tokens should be unpredictable,
  sent only over encrypted connections, kept out of script reach where
  possible, renewed at login and privilege change, and invalidated at
  logout and after inactivity.
- **Access control** decides what the caller may do. It must be checked
  on the server for every object and every action, using the identity
  from the session rather than identifiers or roles sent by the client.
  Deny by default; a new endpoint without a rule should refuse.

## Section: Input, output and the browser

- **Input handling.** Validate type, length and format against what the
  feature needs, on the server. Validation narrows input; it does not make
  it safe for every use.
- **Output encoding.** Encode data for the context it is placed in (page
  text, attribute, script, URL), at the point of output. Use parameterised
  interfaces for queries and commands instead of building them from
  strings.
- **Cross-site request forgery.** State-changing requests should carry
  proof they came from the application's own pages, such as a token tied
  to the session, backed by cookie settings that restrict cross-site
  sending.
- **Cross-origin sharing.** Only named, trusted origins should be allowed
  to read responses with credentials. Reflecting any origin, or allowing
  a null origin, undoes the browser's isolation.
- **Security headers.** Headers that restrict framing, script sources,
  content sniffing and downgrade to plain connections reduce the damage
  of other flaws. Their absence matters when there is something for them
  to protect.

## Section: Secrets and logging

- **Secrets.** Keys, tokens and passwords belong on the server, out of
  client bundles, responses, error messages and source history. Each
  should have the least privilege it needs and a way to be rotated.
- **Error handling.** Errors should tell the user what happened without
  exposing stack traces, queries or internal addresses.
- **Logging.** Security-relevant events (logins, failures, permission
  changes, access to sensitive data) should be recorded with enough
  context to investigate, without storing secrets or more personal data
  than needed. From outside you can rarely see this; ask rather than
  assume.
