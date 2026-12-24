---
id: finding-validation
name: Finding validation
summary: Prove a suspected issue with reproducible evidence and rule out the usual false positives before it becomes a finding.
category: finding-validation
version: 1.0.0
applies_to:
  modules: [findings, proxy, history, repeater, comparer]
  objects:
    - kind: finding
      status: [new, triaging]
    - kind: flow
    - kind: repeater_send
requires_context:
  - kind: finding
requires_grants:
  - findings.read
  - http_evidence.read
compatible_with:
  - findings.read
  - history.read
  - repeater.send
  - comparer.diff
  - findings.update
  - notes.write
config:
  engagement:
    type: enum
    values: [bug-bounty, pentest, audit]
    default: pentest
    description: Changes how much proof of impact the report needs.
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: baseline
    check: Do you have a baseline response for the same request without your input, captured in the same session?
  - id: clean-session
    check: Does the behaviour reproduce from a clean session, not only in the session where you first saw it?
  - id: marker
    check: Is the effect tied to a unique marker you sent, so it cannot be explained by content already on the page?
  - id: body-differs
    check: Does the response body or the server state differ from the baseline, not only the status code or the length?
  - id: layer
    check: Did the request reach the component you think is affected, rather than being answered by a proxy, cache, gateway or validation layer in front of it?
  - id: twice
    check: Did it reproduce at least twice, with the requests and responses kept as evidence?
  - id: outcome
    check: Is there a concrete outcome you observed (data read, state changed, code reached), not only one you infer?
  - id: alternatives
    check: Have you written down the innocent explanations you considered and why the evidence rules them out?
  - id: linked
    check: Are the flows, comparisons and notes that prove it linked from the finding?
---

# Finding validation

A suspicion becomes a finding when someone else could follow your
evidence and reach the same conclusion. Validation is the work between
the two: reproduce the behaviour, compare it with a baseline, rule out
the ordinary explanations, and keep everything that proves it in the
workspace.

## How to validate

1. **Capture a baseline.** Send the request without your input (or with a
   harmless value) and keep the response. Every later comparison is
   against this baseline, from the same session and as close in time as
   possible.
2. **Send a marker.** Use a value that cannot occur by chance, such as a
   random string, and look for that exact value in the effect. A
   reflection you cannot tie to your marker may be content that was there
   already.
3. **Compare bodies, not codes.** Open both responses in the Comparer. A
   different status code or length is a hint; the body or a change in
   server state is the evidence.
4. **Find the layer that answered.** An error from a gateway, a web
   application firewall, a cache or an input validator does not show
   that the application behind it is affected. Look at the headers and the
   body: which component produced this response?
5. **Reproduce from scratch.** Repeat from a clean session with a fresh
   account or token, at least twice. Send the requests from Repeater so
   they are recorded in the workspace.
6. **Name the outcome.** Write what you observed, in one sentence, and
   what you did not observe. "The response contains another user's email
   address" is an outcome; "this could expose data" is not.
7. **Record it.** Link the baseline, the proving requests, the comparison
   and your notes from the finding, and set the finding's status. If the
   evidence does not hold, say so and close it as a false positive: a
   recorded negative result is part of the research.

When the finding is proven, rate it with [[skill:severity-assessment]].

## Stop and reconsider when

- the effect appears only in your own session or browser;
- the only difference is timing, and you have not measured it carefully;
- you cannot find your marker in the effect;
- the response came from a component in front of the application;
- the same result appears with an obviously invalid input.

## What this skill cannot do

Validation shows that behaviour exists under the conditions you tested.
It does not show that no other conditions matter, and it is not a
severity rating. Keep the two separate.

## Section: Common false positives

- **Reflection without execution.** Your input appears in the response but
  inside a context where it is inert (escaped, in a JSON string served with
  a non-HTML content type, in an attribute that is never interpreted).
  Check the content type and the exact context.
- **Cached or shared content.** A cache returns the same body to everyone,
  so a "leak" may be your own earlier response. Vary a cache-busting
  parameter and compare.
- **Validation errors mistaken for access.** A request that fails input
  validation can return a different code or a verbose message without
  ever reaching an authorization check. A different error is not access.
- **Soft errors.** Some applications answer every path with a 200 and an
  error page. Compare with a request for a path that cannot exist.
- **Version banners.** A version string suggests a known issue; it does not
  show the issue is present. Patches are often backported without changing
  the banner.
- **Your own privileges.** A test account with more rights than intended
  makes access control look broken. Confirm what the account is supposed
  to see.

## Section: Timing and blind behaviour

When the evidence is a delay or an out-of-band signal, one observation
proves little:

- measure the baseline several times and note the spread;
- repeat the test enough times that the difference stands out from that
  spread, and keep every measurement;
- vary the delay you ask for and check that the response time follows it;
- for out-of-band signals, use a unique marker per attempt and make sure
  the signal came from the target and not from a scanner, a mail filter
  or a link preview service.

Record the measurements in a note with the requests linked, so another
person can judge the result.

## Section: Recording the result

Validation produces a result on the finding itself: which checks passed,
which failed and why, with the evidence linked. Keep the check ids of
this skill when you record them; they stay stable across versions. A
short validation note on the finding usually contains:

- the claim in one sentence;
- the baseline and the proving requests, referenced by id;
- the comparison that shows the difference;
- the explanations you ruled out;
- what remains uncertain.

## Section: Negative results

A test that did not confirm the suspicion is worth writing down. Note
what you tried, against which version and with which inputs, and why
you stopped. It keeps you and your colleagues from repeating the work
and makes a later regression easy to spot.
