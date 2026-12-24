---
id: research-memory
name: Research memory
summary: Keep notes as you work, link them to flows, findings and targets, and leave the workspace in a state that you, a colleague or an agent can resume.
category: research-memory
version: 1.0.0
applies_to:
  modules: [notes, history, findings, agent]
  objects:
    - kind: note
    - kind: note_folder
    - kind: flow
    - kind: finding
    - kind: target
    - kind: conversation
requires_grants:
  - notes.read
  - notes.create
  - workspace.read
compatible_with:
  - notes.read
  - notes.write
  - history.read
  - findings.read
  - targets.read
  - annotations.set
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: running-note
    check: Is there a running note for the current session, written while you work rather than afterwards?
  - id: hypotheses
    check: Are your hypotheses written down, each with what would confirm or refute it?
  - id: tried
    check: Does the note say what you tried, with which inputs, and what happened?
  - id: negatives
    check: Are negative results and dead ends recorded with the reason you stopped?
  - id: linked
    check: Are the flows, findings and targets the note talks about linked from it?
  - id: named
    check: Does the note follow the workspace's naming and folder conventions so it can be found later?
  - id: open-questions
    check: Is there a list of open questions and next steps at the end of the session?
  - id: resumable
    check: Could someone who has never seen this work pick it up from the notes alone?
---

# Research memory

Research is mostly trying things that do not work, and the record of
that work is easy to lose. Notes written while you test keep the
reasoning next to the evidence: what you suspected, what you sent, what
came back and what you decided. They let you resume tomorrow, let a
colleague take over, and let an agent help without starting from zero.

## How to keep research memory

1. **Open a running note.** Start a note for the session before the first
   request, in the folder for the target or the area you are working on.
2. **Write the hypothesis first.** One or two sentences on what you
   suspect and what result would confirm or refute it. A test without a
   stated hypothesis is hard to judge later.
3. **Log as you go.** For each attempt, note what you changed, why, and
   what you observed. Short lines are fine; the flows hold the detail.
4. **Link, do not paste.** Link the flows from History, the Repeater
   sends, the findings and the targets the note refers to. A link keeps
   the evidence exact and the note readable.
5. **Record what failed.** A dead end with its reason ("the parameter is
   validated server side, tried these encodings") saves the next person
   the same hour.
6. **Promote what holds.** When a hypothesis is confirmed, open or update
   the finding and link the note from it. When it is refuted, mark it so
   in the note.
7. **Wrap up the day.** End the session with a short summary, the open
   questions and the next steps. This is the part a reader will look at
   first.

## Stop and reconsider when

- you notice you are repeating a test without checking whether you ran
  it before;
- a note mentions a request that you cannot find in the workspace;
- notes for one target are spread across folders with no index;
- a note contains secrets, tokens or personal data that do not need to
  be there.

## What this skill cannot do

Notes record what you chose to write. They do not replace the evidence in
History or the findings, and they cannot recover reasoning that was
never written down. Write it while it is fresh.

## Section: Naming and folders

A predictable structure makes notes findable without search:

- one folder per target or engagement, with subfolders by area when it
  grows (authentication, billing, file handling);
- session notes named by date and topic, for example
  `2026-11-29 invoice access`;
- one index note per folder that lists the main notes, the open
  hypotheses and the related findings;
- tags for state (open, confirmed, refuted) rather than long titles.

Agree the convention with your team once and keep to it.

## Section: Hypotheses and negative results

Write each hypothesis as a claim that a test can answer. Under it, list
the attempts and their results, and close it with a verdict: confirmed,
refuted, or parked with the reason. Refuted and parked hypotheses stay
in the note. They show what was covered, they help spot a regression
when behaviour changes, and they keep the same idea from being tested
twice.

## Section: Making work resumable

A note is resumable when a reader can answer three questions from it:
where the work stands, what evidence supports that, and what to do next.
At the end of a session check that:

- the summary states the current understanding in a few sentences;
- every claim points to a flow, a finding or another note;
- open questions are phrased so someone else can act on them;
- anything that needs the owner's decision is marked as such.

The same structure helps an agent working in the workspace: it reads the
summary and the links, and continues from the next steps instead of
guessing.
