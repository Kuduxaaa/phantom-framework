---
id: professional-reporting
name: Professional reporting
summary: Write a report in Reports that fits its audience, with reproducible steps, honest severity, linked evidence and redaction checked before export.
category: reporting
version: 1.0.0
applies_to:
  modules: [reports, findings]
  objects:
    - kind: report
      status: [draft, in_review]
    - kind: report_section
    - kind: finding
      status: [validated]
requires_context:
  - kind: report
requires_grants:
  - reports.read
  - reports.update
  - findings.read
compatible_with:
  - report.read
  - report.draft
  - report.validate
  - report.export
  - findings.read
  - history.read
depends_on:
  - id: severity-assessment
    version: ^1.0
config:
  audience:
    type: enum
    values: [program, client, engineering]
    default: program
    description: Who reads the report first, which changes the order and depth of each section.
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: audience
    check: Is it clear who reads the report first, and is the structure chosen for them?
  - id: summary
    check: Does the summary state the issue, the affected asset and the impact in a few plain sentences?
  - id: steps
    check: Can the steps to reproduce be followed by someone who has never seen the target, without guessing?
  - id: evidence
    check: Is each claim backed by linked evidence from the workspace, with requests and responses trimmed to what matters?
  - id: severity
    check: Does the severity match the finding's rationale, and is the rationale included?
  - id: remediation
    check: Is the remediation advice specific to the cause and realistic for the owner?
  - id: tone
    check: Is the language factual, without exaggeration, speculation presented as fact, or blame?
  - id: redaction
    check: Have tokens, credentials, personal data and unrelated user data been redacted from every section and attachment?
  - id: validated
    check: Did the report pass validation in Reports before export?
---

# Professional reporting

A report is how research becomes action. Its reader decides, often in a
few minutes, whether the issue is real, how urgent it is and what to do.
A good report makes that easy: it says what happened, shows the proof,
gives an honest rating and suggests a fix, all in plain language.

## How to write the report

1. **Know the reader.** A program triager wants to reproduce quickly. A
   client executive wants impact and priority. Engineers want the cause
   and the fix. Choose the order and depth of each section for the first
   reader, and keep the others in mind.
2. **Start from validated findings.** Only findings that passed
   validation belong in the report. Pull them into Reports so the
   evidence and rationale come with them.
3. **Write the summary last, place it first.** In a few sentences: what
   the issue is, where it is, what an attacker can do and under which
   conditions.
4. **Describe the impact as demonstrated.** Use the outcome and rationale
   from the finding ([[skill:severity-assessment]]). Separate what you
   showed from what might follow.
5. **Write reproducible steps.** Number them, state the starting point
   (account, role, page), and give each request exactly. Test the steps
   yourself from a clean session.
6. **Attach the evidence.** Link the proving flows and comparisons, and
   trim each request and response to the parts that matter.
7. **Suggest a remediation.** Address the cause, not only the request you
   sent ([[skill:remediation-guidance]]).
8. **Redact and validate.** Remove secrets and personal data, then run
   the report's validation in Reports and fix what it flags before
   export.

Export prepares the document. Submitting it to a program or a client is
done by you, the researcher, never by an agent.

## Stop and reconsider when

- a step only works in your own session or with knowledge not written in
  the report;
- the severity in the report differs from the rationale on the finding;
- the impact section describes outcomes you did not demonstrate;
- evidence contains another user's data that the reader does not need.

## What this skill cannot do

A clear report does not make a weak finding strong, and it cannot know
the owner's priorities. It presents the evidence honestly and leaves the
decision to the reader.

## Section: Structure by audience

- **Program triager.** Title, short summary, steps to reproduce, evidence,
  impact, severity with rationale, remediation. Steps come early because
  reproduction is the first thing they do.
- **Client executive.** Summary of all findings with their ratings, the
  business effect in plain terms, and the recommended order of fixes.
  Technical detail goes in an appendix.
- **Engineers.** Affected component, cause as far as you can tell,
  reproduction, evidence, and remediation with enough detail to plan the
  change and a retest.

## Section: Tone and wording

Write in the past tense for what you did and the present tense for what
the system does. Prefer exact statements: "the response contains the
email address of the account with id 1042" rather than "sensitive data
is exposed". Avoid alarming adjectives, guesses stated as facts and any
blame aimed at the team that built the system. Where you are uncertain,
say so and say what evidence would settle it.

## Section: Redaction before export

Check every section and attachment, not only the body text:

- session tokens, cookies, API keys and passwords, including in headers;
- personal data of real users that the proof does not require;
- internal host names or addresses the reader should not receive;
- identifiers of other customers or tenants.

Replace each with a clear placeholder so the steps still read correctly,
and keep the unredacted evidence in the workspace, linked from the finding.
