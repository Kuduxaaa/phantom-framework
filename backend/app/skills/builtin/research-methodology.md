---
id: research-methodology
name: Research methodology
summary: Plan and run an engagement as a loop of mapping, hypotheses and tests, with time boxes, tracked coverage and a clear point to stop.
category: research-methodology
version: 1.0.0
applies_to:
  modules: [overview, targets, assets, history, notes, findings]
  objects:
    - kind: workspace
    - kind: target
    - kind: note
requires_grants:
  - engagement.read
  - workspace.read
  - notes.read
compatible_with:
  - workspace.scope
  - targets.read
  - assets.read
  - history.read
  - findings.read
  - notes.read
  - notes.write
depends_on:
  - id: authorization-and-scope-validation
    version: ^1.0
config:
  engagement:
    type: enum
    values: [bug-bounty, pentest, audit]
    default: pentest
    description: Changes what coverage means and what the engagement owes at the end.
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: authorized
    check: Is the authorization confirmed and the workspace scope checked against it before any testing starts?
  - id: goal
    check: Is the goal of the engagement written down in one or two sentences, with its type and end date?
  - id: map
    check: Is there a map of the target (hosts, features, roles, entry points) built from traffic in History?
  - id: hypotheses
    check: Is each test tied to a written hypothesis about a specific feature, rather than run at random?
  - id: time-box
    check: Does every line of investigation have a time box, and do you review it when the box runs out?
  - id: coverage
    check: Is coverage tracked per feature and role, including what was tested and found clean?
  - id: recorded
    check: Are results, positive and negative, recorded as findings or notes linked to the evidence?
  - id: stop
    check: Do you know what condition ends the engagement, and have you checked it recently?
---

# Research methodology

Good research is repeatable. Two people working the same target should be
able to explain what they covered, why they chose it and what they found
clean. This skill describes the loop that makes that possible and how to
fit it to the kind of engagement you are running.

## How to run an engagement

1. **Confirm authorization.** Before anything else, check the written
   authorization and the workspace scope with
   [[skill:authorization-and-scope-validation]]. The loop below only runs
   inside that scope.
2. **Write the goal.** One or two sentences in a pinned note: the
   engagement type, what the client or program cares about, the end date.
   Every later choice is measured against it.
3. **Map before you test.** Browse the application through the proxy as
   each role you have, and let History collect the traffic. Record hosts
   in Assets and Targets, and list features, roles and entry points in a
   map note. Use [[skill:asset-classification]] for each new host.
4. **Form hypotheses.** For each feature, write what could go wrong and
   why you think so: "the export endpoint takes an account id from the
   query string; it may not check that the id belongs to the caller". A
   threat model ([[skill:threat-modeling]]) helps you rank them.
5. **Test one hypothesis at a time.** Use Repeater for single requests,
   Comparer for differences and Intruder only where the rules of
   engagement allow automation. Keep the time box in view. For anything
   behind a login — authenticated endpoints, IDOR/BOLA, privilege
   escalation, state-changing flows — follow
   [[skill:authenticated-and-access-control-testing]]: replay the captured
   session with the Repeater rather than rebuilding credentials by hand.
6. **Validate and record.** A result that holds goes through
   [[skill:finding-validation]]. A result that does not is a negative
   note on the feature. Both update the coverage map.
7. **Return to the map.** New behaviour opens new hypotheses. Repeat until
   the stop condition is met.

## Stop and reconsider when

- you have tested for an hour without a hypothesis you could write down;
- a time box has run out twice on the same idea;
- the target changes under you (new release, new scope, new policy);
- a test would need a technique or rate the rules do not allow;
- coverage shows a whole area untouched near the end date.

## What this skill cannot do

It gives the work a shape. It does not decide what is in scope, what
matters most to a particular client or when a finding is good enough;
the authorization, the goal note and your judgement do.

## Section: Engagement types

- **Bug bounty.** Depth over breadth. Coverage is your own choice, and the
  output is a small number of well-proven reports. Read the program's
  exclusions and known-issue list first so you do not spend time on
  behaviour it will not accept.
- **Penetration test.** Breadth within a fixed window. The client expects
  every in-scope area to be looked at, so coverage, including areas found
  clean, is part of the deliverable. Agree the test accounts and contact
  route before the window opens.
- **Code audit or assessment.** The source is available, and hypotheses
  come from reading it as much as from traffic. Confirm a code-level
  suspicion against a running instance in scope where you can, and use
  [[skill:secure-code-review]] for the reading itself.
- **Internal review.** A team examining its own systems with an agreed,
  narrow scope. The same loop applies; the authorization is usually an
  internal sign-off, and it still belongs in the workspace.

## Section: Time-boxing

Give each line of investigation a fixed budget before you start, such as
forty-five minutes for one hypothesis. When the budget runs out, decide
in writing: extend once with a reason, park it with a note on what is
left, or close it as a negative result. Parked items are reviewed at the
start of each working session. The point is not speed; it is to notice
when a rabbit hole has stopped producing evidence.

## Section: Coverage tracking

Keep a coverage note per target with one row per feature and role, and
for each row the state: not started, in progress, tested clean, finding.
Link each row to the flows, notes and findings behind it, so the state
can be checked rather than trusted. Near the end of an engagement the
note shows what remains, and it becomes the coverage section of the
report ([[skill:professional-reporting]]).

## Section: When to stop

An engagement ends at the end date, when the goal is met, or when the
authorization changes. Before you stop, close or park every open line,
make sure each finding has its evidence linked, and write a short
summary note: what was covered, what was not and why, and what you would
look at next. That note is what makes the work resumable by you or by
someone else ([[skill:research-memory]]).
