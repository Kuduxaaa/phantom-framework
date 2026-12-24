---
id: duplicate-review
name: Duplicate review
summary: Before reporting, check whether a finding repeats one already in the workspace, decide whether it shares a root cause, and merge or link it.
category: duplicate-review
version: 1.0.0
applies_to:
  modules: [findings, reports]
  objects:
    - kind: finding
      status: [new, triaging, validated]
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
  - history.read
  - comparer.diff
  - notes.write
  - report.read
depends_on:
  - id: finding-validation
    version: ^1.0
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: searched
    check: Did you search the workspace's findings by endpoint, parameter, component and issue type, not only by title?
  - id: closed-too
    check: Did the search include findings already reported, resolved, or marked duplicate or false positive?
  - id: root-cause
    check: For each candidate, did you compare the root cause rather than the symptom or the payload?
  - id: same-fix
    check: Would a single fix in one place resolve both, or would each need its own change?
  - id: variant
    check: If it is a variant, is the difference (another endpoint, parameter, role or path to the same flaw) written down?
  - id: original
    check: Is the original finding chosen by clear criteria, such as the earliest validated or the one with the best evidence?
  - id: marked
    check: Is the duplicate's status set to duplicate, with a link to the original and a one-line reason?
  - id: evidence-kept
    check: Was useful evidence from the duplicate linked to the original rather than lost?
---

# Duplicate review

A workspace collects findings from several people, sessions and tools, and
the same flaw tends to show up more than once under different names.
Reporting it twice wastes the reader's time and splits the evidence.
Reporting two separate flaws as one hides work that needs doing. A
duplicate review decides which case you are in before the finding moves
on.

## How to review for duplicates

1. **State the root cause.** In one sentence, say why the issue exists,
   not what it looks like: "the export handler does not check the
   tenant of the requested report", not "IDOR on /export".
2. **Search the workspace.** In Findings, search by host, endpoint, parameter,
   component and issue type. Include every status, also reported,
   resolved, duplicate and false positive; an earlier closed finding may
   already explain this one.
3. **Compare candidates.** For each candidate, read its root cause and
   evidence. Open the proving requests side by side in the Comparer when
   it is not clear from the text.
4. **Decide the relationship.** Same root cause and same fix: duplicate.
   Same root cause reached a different way: variant of one finding.
   Same symptom, different cause: separate findings that should
   reference each other.
5. **Choose the original.** Prefer the earliest validated finding, unless
   another has clearly better evidence; then say why in both.
6. **Merge or link.** Mark the duplicate with status duplicate and a link
   to the original, with a one-line reason. Link its useful evidence from
   the original. For a variant, add the new location to the original's
   affected list instead of opening a new finding.
7. **Revisit after a fix.** When the original is resolved, check each
   duplicate and variant separately. A fix that covers one path may leave
   another open.

## Stop and reconsider when

- the only thing the two findings share is the issue type;
- one finding needs an account or role the other does not;
- you are merging to make a list shorter, not because the fix is the same;
- the candidate original is a false positive and yours is validated;
- you cannot say what single change would fix both.

## What this skill cannot do

It can only compare against what is in the workspace. A program may already
know about the issue from someone else; that decision is theirs. Record
what you checked so your own decision can be reviewed.

## Section: Root cause or symptom

Two findings share a root cause when the same missing or faulty check,
in the same code or configuration, explains both. Signs of a shared
cause:

- the same handler or shared function serves both endpoints;
- the same parameter is processed by the same code on different routes;
- changing one setting would remove both behaviours.

Signs of separate causes despite a similar symptom:

- different components or services answer the requests;
- one is a missing check, the other a check that can be bypassed;
- the fixes would land in different places or be owned by different teams.

## Section: Variants

A variant is the same flaw reached by another route: another endpoint
using the same handler, another parameter feeding the same sink, another
role that skips the same check. Keep variants on one finding with a list
of affected locations, each with its own proving request. Rate the
finding by its worst demonstrated variant
([[skill:severity-assessment]]), and make sure remediation covers every
listed location.

## Section: Recording the decision

On the duplicate, write the original's reference, the shared root cause
in one sentence and the evidence you compared. On the original, add a
link back. When two findings stay separate despite looking alike, add a
short note to both saying why, so the next reviewer does not merge them.
