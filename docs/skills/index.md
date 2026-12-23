# Skills

Status: **available in the interface** (registry, REST, read-only MCP, fourteen
built-in skills, the Skills page, the composer picker, the loaded-skills
chip in conversations) ([Skills Engine](../design/skills-engine.md)).

Skills are Phantom's research method, written down. Each skill describes
how to do one part of security research well: validate a finding, rule
out a false positive, rate severity, check scope, collect evidence, write
the report. You and your agents use the same skills, inside the same
permissions.

## What a skill gives you

- **Guidance in context.** Open a finding that is still being triaged and
  Phantom suggests the validation skill; draft a report and it suggests
  the reporting skill. Nothing is forced; you choose what to use.
- **A checklist with a result.** Skills with checks record which ones
  passed on the object itself, for example on the finding, so the review
  is part of the evidence.
- **The same method for agents.** When an agent helps you, it sees the
  skills you selected, loads only what it needs, and acts only through the
  capabilities its token allows.

## Kinds of skills

| Kind | Where it lives | Who changes it |
|---|---|---|
| Built-in | ships with Phantom | updated with Phantom; copy it to customize |
| Custom | your library, every vault | you |
| Vault | one vault, e.g. a program's rules | you; removed with the vault |

## Using skills

- **Skills page.** Open it from **More › Library › Skills** or with `G`
  then `K`. The list on the left follows the active vault: that vault's skills, your
  own and the built-in ones, by category, with a filter for each kind.
  A skill opens on three tabs:
  - **Overview**: the checklist, the method, the sections an agent loads
    on demand, and beside them where the skill is offered, the grants it
    expects, what it works with, its dependencies, references and
    provenance. Instructions the scanner flagged are shown first.
  - **SKILL.md**: the source. Your own skills are edited here and checked
    as you type; Save adds a version. Built-in skills are read-only:
    **Customize** copies one into your library under the same id, and your
    copy takes its place.
  - **Versions**: every saved version, what changed since an older one,
    and Restore, which saves the old text again as a new version.

  The switch in the head turns a skill on or off; in a vault it applies
  to that vault only. **New** starts from a valid template and lets you
  save to your library or to the vault, **Import** (the arrow in the
  library header) reads a `SKILL.md` file into your library, and
  **Export** downloads one. Every row has the same actions on right-click.
- **In the Agent composer.** The **Skills** button next to the agent
  name lists the skills that fit what is on screen (on Findings, for
  example, finding validation and severity assessment) and every skill
  that is on. A picked skill becomes a chip above the field, like any
  attached object; click it to open the skill, or remove it. The agent
  receives only the skill's id with the message and loads the text itself,
  within its own permissions; nothing is pasted into the prompt.
- **In conversations.** Once the agent loads a skill, a small chip in the
  conversation header ("2 skills") says so. It lists each skill with its
  version, the parts the agent read (method, summary, a named section) and
  the tokens they took; click one to open it on the Skills page.

## What skills never do

- Run code, install anything or fetch from the network.
- Grant an agent access. A skill can mention sending a request; only the
  agent's permissions and your approvals decide whether it may.
- Override scope, redaction, vault isolation or approvals.

## Built-in skills

| Skill | For |
|---|---|
| Authorization and scope validation | Checking the authorization, the vault scope, ownership and the rules of engagement before you test |
| Finding validation | Proving a suspected issue with a baseline, a marker and reproducible evidence; common false positives |
| Severity assessment | Rating a validated finding from what was demonstrated, its preconditions and its reach, with a written rationale |
| Research methodology | Planning and running an engagement: its type, the recon to record loop, time boxes, coverage and when to stop |
| Threat modeling | Mapping assets, trust boundaries, data flows and entry points to decide what to test first |
| Asset classification | Judging who owns an asset, its environment and sensitivity, with a recorded confidence |
| Defensive application security | What each common control is meant to do, so a missing or misapplied one is recognised and the right defence named |
| Secure code review | Tracing untrusted data from entry points to sinks in vault files and confirming suspicions against the target |
| Evidence integrity | Collecting the minimum, redacting, keeping provenance and never altering captured evidence |
| Duplicate review | Telling a new root cause from a variant of a known one before reporting, and linking duplicates |
| Remediation guidance | Concrete, testable fixes for the root cause, with interim mitigations and how to verify them |
| Regression verification | Replaying the proving requests after a fix, testing variants and recording the result on the finding |
| Research memory | Notes that keep hypotheses, attempts and negative results so work can be resumed by anyone |
| Professional reporting | A report for its audience: summary, impact, reproducible steps, evidence, remediation, redaction |

## For integrations

The registry is served at `/api/v1/skills` (built-in and global skills)
and `/api/v1/vaults/{id}/skills` (a vault's view): list, search,
categories, one skill with its checks, content by part under a token
budget, suggestions for a context, versions, diff, validate, import and
export. Agents use the read-only MCP tools `skill_list`, `skill_get` and
`skill_suggest` with the `skills.read` grant ([MCP](../agents/mcp.md)).

## Writing your own

See [Skill format](./format.md) for the file layout and
[Writing skills](./development.md) for how to write one that works well.
