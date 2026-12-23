---
id: severity-assessment
name: Severity assessment
summary: Rate a validated finding from what was actually demonstrated, its preconditions and its context, and write down why.
category: severity-assessment
version: 1.0.0
applies_to:
  modules: [findings, reports]
  objects:
    - kind: finding
      status: [validated, reported]
    - kind: report
      status: [draft, in_review]
requires_context:
  - kind: finding
requires_grants:
  - findings.read
  - findings.update
compatible_with:
  - findings.read
  - findings.update
  - assets.read
  - report.draft
depends_on:
  - id: finding-validation
    version: ^1.0
config:
  rubric:
    type: enum
    values: [program, cvss, internal]
    default: program
    description: The rating system the engagement uses; the program's own rubric wins when there is one.
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: validated
    check: Has the finding passed validation, with its evidence linked?
  - id: demonstrated
    check: Is the rating based on an outcome you demonstrated, not on the worst outcome you can imagine?
  - id: preconditions
    check: Are the preconditions (account, role, user interaction, configuration, network position) written down and reflected in the rating?
  - id: scale
    check: Do you know which data or functions are affected and for how many users or tenants?
  - id: exposure
    check: Is it clear whether the affected component is reachable from the internet, an internal network or only locally?
  - id: mitigations
    check: Have you checked for controls that limit the impact (rate limits, monitoring, re-authentication, isolation)?
  - id: rubric
    check: Did you apply the engagement's rubric, and does the rating match its definitions?
  - id: rationale
    check: Is there a short written rationale that someone else could check against the evidence?
---

# Severity assessment

Severity tells the reader how urgently to act. It is only useful when it
is honest and explained. Rate what you demonstrated, account for what an
attacker needs before they can do it, and write the reasoning next to the
rating so it can be checked and corrected.

## How to rate

1. **Start from the validated outcome.** Take the one-sentence outcome from
   validation ([[skill:finding-validation]]). If you have not demonstrated
   an impact, the rating cannot rest on it; say what further evidence
   would change the rating instead.
2. **List the preconditions.** Does it need an account, a particular role,
   a victim's action, a non-default configuration, a position on the same
   network? Each one lowers likelihood, and the reader needs to know them.
3. **Describe the impact concretely.** Which data can be read or changed,
   which actions performed, for whom? Confidentiality, integrity and
   availability are useful headings; the specific data and functions are
   what matter.
4. **Measure the reach.** One user, every user of a tenant, every tenant?
   Reachable from the internet or only from inside? Look at the asset's
   exposure in the asset inventory.
5. **Look for limiting controls.** Rate limits, re-authentication, logging
   and alerting, network isolation and short-lived tokens all reduce real
   impact. Note the ones you verified, not the ones you assume.
6. **Apply the rubric.** Use the engagement's rating system as written. If
   the program publishes its own rubric, it takes precedence over a generic
   score. Where you use a vector-based score, record the vector, not only
   the number.
7. **Write the rationale.** Two or three sentences: the outcome, the
   preconditions, the reach and the rubric entry it matches. Save it on the
   finding with the rating.

## Keep it honest

- Do not raise a rating because a chain is theoretically possible. Rate the
  chain only if you demonstrated each link.
- Do not lower a rating because the fix looks easy; severity is about
  impact, not effort.
- When two ratings are defensible, choose the one the evidence supports
  best and explain the alternative in the rationale.
- Revisit the rating when new evidence arrives, and keep the earlier
  rationale in the finding's history.

## What this skill cannot do

It cannot know the business: a low-rated issue on a payment flow may
matter more to its owner than a high-rated one on a test page. Say what
you could not assess and invite the owner to adjust.

## Section: Rating chains

A chain of issues is rated by its demonstrated end result, with the
preconditions of its first link. Record each link as its own finding or
as a clearly separated part of one finding, rate each link alone as well,
and explain in the rationale which link makes the chain possible. If one
link is unproven, rate what is proven and describe the rest as a
hypothesis.

## Section: Business context

Context the engagement provides can change the rating within the rubric:
regulated data, the number of customers on the affected component, the
role of the asset in revenue or safety. Use only context you were given
or can show, cite it in the rationale, and keep personal or client
details out of the rating text so it can be shared.

## Section: Common overrating

- treating a version banner as a demonstrated vulnerability;
- rating stored data exposure by the whole database when only one record
  was shown;
- ignoring that the attack needs the victim to be logged in to a specific
  page or to click a link;
- counting a self-only effect (only the attacker's own account is
  affected) as an issue for other users;
- rating an internal-only component as if it were on the internet.

## Section: Writing the rationale

A rationale that holds up names the evidence and stays short:

> Another user's invoice can be read by changing the invoice id in the
> download request (flow referenced on the finding). Needs any customer
> account; no victim action. Affects every customer's invoices. No rate
> limit observed. Rated high under the program's rubric, "access to other
> users' sensitive data".

Keep the rationale with the finding so the report draws on it instead of
restating it.
