---
id: threat-modeling
name: Threat modeling
summary: Build a practical threat model of a web or API target from the workspace's traffic and assets, and rank which abuse cases to test first.
category: threat-modeling
version: 1.0.0
applies_to:
  modules: [targets, assets, history, notes, overview]
  objects:
    - kind: target
    - kind: asset
    - kind: workspace
    - kind: note
requires_context:
  - kind: target
requires_grants:
  - engagement.read
  - http_evidence.read
  - notes.read
  - notes.create
compatible_with:
  - targets.read
  - assets.read
  - history.read
  - findings.read
  - notes.read
  - notes.write
depends_on:
  - id: authorization-and-scope-validation
    version: ^1.0
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: in-scope
    check: Is the model limited to assets inside the workspace scope, with out-of-scope dependencies marked as such?
  - id: assets
    check: Are the things worth protecting listed (data, functions, money, reputation), each with who should reach it?
  - id: actors
    check: Are the actors listed, from anonymous visitor to administrator, including other tenants?
  - id: boundaries
    check: Are the trust boundaries marked, where data or a request moves from one level of trust to another?
  - id: entry-points
    check: Is every entry point tied to traffic in History, not only to documentation or guesses?
  - id: abuse-cases
    check: Is each abuse case written as an actor, an entry point and an outcome?
  - id: ranked
    check: Are the abuse cases ranked by impact and plausibility, with the reason for the order?
  - id: note
    check: Is the model saved as a note linked from the target and kept up to date as the map changes?
---

# Threat modeling

A threat model is a short argument about where a target is most likely
to fail and what it would cost. For research it has one job: decide what
to test first. Build it from what the workspace actually contains, keep it
small enough to revise, and let the tests correct it.

## How to build the model

1. **Start from the evidence.** Read the target's flows in History, its
   assets and any notes from mapping. The model describes the system you
   observed, not the one the documentation describes.
2. **List what is worth protecting.** Personal data, payment functions,
   account control, tenant separation, administrative actions, secrets
   held by the server. For each, note who is supposed to reach it.
3. **List the actors.** Anonymous visitor, registered user, user of
   another tenant, support staff, administrator, integrating service.
   Write which of these you have accounts for.
4. **Draw the trust boundaries.** Mark where a request crosses from one
   level of trust to another: browser to server, public API to internal
   service, one tenant to another, user role to administrative role.
   Most serious issues sit on a boundary.
5. **Trace the data flows.** For each protected asset, follow how it is
   created, read, changed and deleted, and which endpoints take part.
   Link the flows that show each step.
6. **Write abuse cases.** Combine an actor, an entry point and an outcome:
   "a user of tenant A reads tenant B's invoices through the invoice
   download endpoint". Keep each case testable.
7. **Rank and save.** Order the cases (see the ranking section), save the
   model as a note linked from the target, and turn the top cases into
   hypotheses for [[skill:research-methodology]].

## Stop and reconsider when

- an entry point in the model has no traffic behind it;
- an abuse case depends on an asset outside the workspace scope;
- the model has grown past what you can review in a few minutes;
- tests keep contradicting an assumption the model rests on.

## What this skill cannot do

A threat model ranks guesses. It does not show that any abuse case is
possible; only a validated test does. It also cannot see components that
never appeared in your traffic, so mark the gaps instead of filling them
with assumptions.

## Section: Trust boundaries in web targets

Boundaries that recur in web and API targets:

- **Client and server.** Anything the browser or a mobile app sends,
  including hidden fields, prices, roles and identifiers, is under the
  user's control.
- **Authenticated and anonymous.** Endpoints that should require a
  session, and those that should not but return more than intended.
- **Role levels.** Functions meant for administrators or support staff
  reachable from ordinary accounts.
- **Tenants.** Shared infrastructure serving many customers, where an
  identifier from one tenant should never resolve in another.
- **Server and its dependencies.** Places where the server fetches a
  URL, renders a template, queries a store or calls an internal service
  using input from a request.

For the controls each boundary should have, see [[skill:defensive-appsec]].

## Section: Ranking abuse cases

Rank each case on two short scales and write the reason next to it:

- **Impact.** What happens if it works: one user's data, many users'
  data, money, account takeover, control over the service.
- **Plausibility.** What the evidence suggests: an identifier you control
  in the request, a missing check seen in a similar endpoint, a feature
  that is new or rarely used.

Test high impact with some evidence first, then high impact on
assumption alone, then the rest. Revisit the ranking after each batch of
tests; a confirmed weakness in one endpoint raises the plausibility of
its neighbours.

## Section: The model as a note

Keep the model in one note per target, with headings for assets, actors,
boundaries, entry points and abuse cases. Reference the target, the
assets and the key flows so the note appears in their backlinks. Mark
each abuse case with its state as tests run: untested, tested clean,
finding (linked). An outdated model misleads, so update it when the map
changes rather than starting a new one.
