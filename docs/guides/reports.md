# Report Studio

Reports built from the research itself: a template's sections, one
section per explicitly chosen finding, the requests that prove it and
notes embedded by reference, rendered to Markdown or a printable HTML
page (PDF is the browser printing that page), validated before export,
reviewed with comments, made final with a frozen snapshot. One backend
service (`app/services/reports/`) serves REST and MCP; the interface is
the Reports page (see Interface).

Phantom never submits a report anywhere. External submission is a
separate, planned capability that will need explicit approval.

## Model

**Report** (`reports`, cascades from the workspace)

| Field | Notes |
|---|---|
| `title` | 1-200 characters, one line; the template's title when omitted |
| `template` | `bug_bounty`, `pentest`, `executive` or `custom` |
| `status` | `draft`, `in_review` or `final` (locked) |
| `audience` | Default view: `technical` or `executive` |
| `branding` | `org_name`, `accent_color` (`#rrggbb` only), `footer` |
| `meta` | `client`, `program`, `tester`, `start_date`, `end_date`, `version` (`1.0` by default) |
| `actor`, `finalized_at` | Last writer (`user` / `agent`); time it last became final |

**Section** (`report_sections`, cascades from the report): `kind`
(`summary`, `scope`, `methodology`, `findings`, `finding`, `evidence`,
`impact`, `limitations`, `remediation`, `appendix`, `retest`, `custom`),
`position`, `title`, `body` (Markdown up to 256 KiB with `[[kind:id]]`
references), `included`, `finding_id`, `note_id`, `evidence_flow_ids`
(at most 20), `actor`.

**Snapshot** (`report_snapshots`): `number` (1, 2, ... per report),
`reason` (`manual` or `final`), `label`, `status`, `title`, `document`
(the resolved report as JSON), `markdown` (technical view), `checksum`
(SHA-256 of the Markdown), `size`, `finding_ids`, `actor`, `created_at`.
Never changed after it is written.

**Comment** (`report_comments`): `section_id` (null for the whole
report, cascades from the section), `author` (`user` / `agent`), `body`
(up to 10,000 characters), `resolved`, `resolved_at`.

Migration: `c8e2f4a6b9d1_research_reports` (after `d5a9c3e7f1b4`).
Additive.

### Data by reference

A finding section stores only the finding's id. Its title, severity,
status, CVSS, CWE / CVE, asset, description, steps (PoC), remediation
and scanner matches are read live on every read and render, so fixing a
finding fixes every draft that shows it. Evidence requests and embedded
notes work the same way, as do `[[kind:id]]` references in any body
(the note syntax, `docs/guides/notes.md`). Deleting an object never touches a
report: it reads as missing and validation flags it. A snapshot is the
only copy: it freezes the resolved document, so it renders the same
forever.

Files attached to a finding as evidence (`docs/files/index.md`) render
under **Evidence files** in its section: name, pinned revision, size,
SHA-256 and the note. They show the revision that was pinned, not the
file as it is now, and they count as evidence for `no_evidence`.

## Templates

| Template | Sections (required in bold) | Required details |
|---|---|---|
| `bug_bounty` | **Summary**, **Severity** (findings table), finding sections, **Impact**, Remediation | program, version |
| `pentest` | **Executive summary**, **Scope** (from the workspace's scope), **Methodology** (OWASP WSTG), **Findings overview**, finding sections, **Limitations**, What to fix first, Retest summary (excluded), Appendix | client, tester, start_date, end_date, version |
| `executive` | **Summary**, **Risk overview**, Business impact, Recommendations | client, version |
| `custom` | Summary, Findings | version |

Each section has a **hint**: what to write there, shown in grey while the
section is empty and never part of the report. Finding sections have one
too (impact and triager notes for bug bounty, business impact for
pentest). A few standard sections, such as the scope, methodology and
limitations of a pentest, start with text of their own, and validation
warns while it is unchanged.

## Generation

`POST /reports` with `template`, `finding_ids` (at most 200),
`note_ids` (at most 50), `evidence: [{finding_id, flow_ids}]`,
`auto_evidence` (default true), `branding`, `meta`:

- template sections in order; the scope section lists what is in scope
  and what is out;
- one finding section per chosen finding after the findings overview,
  most severe first, titled after the finding;
- evidence: the chosen requests, then (with `auto_evidence`) requests
  that the finding's own text or notes referencing it mention, existing
  ones only;
- each chosen note embedded as a section before the appendix.

A finding, request or note outside the workspace is refused (`422` naming
the ids) and nothing is stored.

## Rendering

Both formats render the same sections. Finding sections are numbered
`F-01`, `F-02`... in report order.

- **Technical** view: every included section. **Executive**: summary
  and findings tables only. A section with nothing in it is not printed.
- `findings` sections add how many findings of each severity and a table
  of them (CVSS and state only when a finding has one to show),
  `remediation` the open findings in the order to fix them, each with the
  first sentence of its fix, when there are two or more, `retest` a retest table (resolved → Fixed, accepted / won't fix →
  Risk accepted, false positive → Not an issue, else Open), `evidence`
  every finding's requests, `appendix` a **Sources** table: the
  Phantom id and request ids of findings with evidence (provenance).
- **Evidence requests** are printed whole: the request and the response
  with their headers, bodies decoded. Headers are cut to 4,000
  characters and a body to 3,000, with a line saying how many are left
  out; a binary body is named by its size and type.
- A finding recorded as **tentative** (a suspected lead, such as a
  version match, not independently proven) carries a Confidence line of
  its own among its facts, in every format and on the standalone HTML/PDF
  page; a `firm` or `certain` finding is unchanged, since there is
  nothing notable to add. The report editor's own card for a finding
  tags a tentative one the same way, next to its severity and status.
- References become the text a reader sees (alias, else label, else
  `(removed kind)`); code is left as written.
- **Markdown** starts with a YAML front matter (title, template, status,
  details, generated time, snapshot number).
- **HTML** is one standalone page: a safe Markdown subset converter
  (`app/core/reports/html_*.py`) escapes every character of the text,
  never passes raw HTML through, and links only `http(s)` and `mailto`
  URLs (`noopener noreferrer nofollow`). The page's
  Content-Security-Policy allows no script, frame, font or remote
  resource. The page opens with the organisation, title, dates and people
  as a grid and, from five sections, linked contents; severities are
  marked with a colour and their name, and each finding starts with what
  is known about it. Print CSS: A4, each finding on a new page, the footer
  on every page. The accent colour marks the title; without one it is
  black.
- **PDF**: the interface opens the HTML page and uses the browser's
  print dialog. The backend has no PDF engine.
- **DOCX** (`format=docx`, **Word document** in the export menu): a Word
  file built from the same Markdown as the Markdown export, so the view
  and credential masking apply the same way. Headings, paragraphs,
  bullet and numbered lists (task items with a box), tables with a header
  row, code in a monospace font, quotes, bold, italics, inline code and
  links (the address after the text) use Word's own styles, so the
  client's template can restyle them. DOCX is a download only; preview a
  report as Markdown or HTML (`app/core/reports/docx.py`).

## Validation

`GET /validate` returns `{ok, errors, warnings}`; each issue has
`level`, `code`, `message`, `section_id` and `details`.

| Code | Level |
|---|---|
| `missing_section`, `excluded_section`, `empty_section` (required ones) | error |
| `missing_metadata` (template's required details) | error |
| `no_findings` | error for bug bounty, else warning |
| `missing_finding`, `missing_evidence`, `missing_note`, `broken_reference` | error |
| `rejected_finding` (false positive, duplicate) | error |
| `unvalidated_finding` (new, triaging), `duplicate_finding`, `no_evidence` | warning |
| `secrets` (counted per section with the shared detector; evidence requests count only when exports keep secrets, since they are masked otherwise) | warning; error when the export policy reveals |
| `starter_text` (a section still holds the template's own text), `open_comments` | warning |

## Review and lifecycle

`draft → in_review → final`; `in_review` and `final` go back to
`draft` (reopen). Making a report final validates it (`409` with the
errors unless `force`), stores a `final` snapshot and locks it: changing
the report or any section answers `409 invalid_state` until it is
reopened. Comments can be added to a final report. Snapshots on demand
(`POST /snapshots`, optional `{label}`), at most 200 per report.

Every move through review is kept as the report's approval history
(`GET /history`, and in the Snapshots drawer): from and to which status,
who moved it (user or agent), whether finalising was forced past
validation errors, and the reviewer's note (`note` in the status change,
up to 2,000 characters). Staying in the same status adds nothing.

### Section history

A section keeps its earlier versions: before its title or body changes,
the version being replaced is stored with who wrote it and when. Edits by
the same writer within ten minutes of the last kept version add nothing,
so autosave while typing keeps one version per writing session, not one
per keystroke; a change by someone else (an agent appending a paragraph,
for example) or after a pause always keeps one. Restoring a version puts
its title and body back and keeps the text it replaces first, so a
restore can be undone. At most 50 versions per section, oldest dropped
first; they are deleted with the section. A final report lists versions
but refuses restores (`409`). In the studio, **History** above the
section title lists the versions (right click: view, copy text,
restore).

A section save that started from an older version than the stored one
(an agent or another window saved meanwhile) is refused with 409
`stale`; the studio stops autosaving and offers **Keep mine**, which
saves your text and always keeps the replaced one as a version, or
**Load theirs**. The stored time counts whole seconds on SQLite, so two
saves within the same second are not told apart.

## Export

`GET /export?format=markdown|html|docx&view=&reveal=&force=` validates first
(`409` with the errors unless `force=true`), then applies the export
redaction policy exactly as note exports do: `redact` (default) masks
credentials in every text of the document and refuses `reveal=true`
(`403`); `reveal` keeps them unless `reveal=false`; `ask` needs
`reveal=true|false` (`409` without). Headers: `X-Phantom-Redacted`,
`X-Phantom-Checksum` (SHA-256 of the file), `Content-Security-Policy`,
`nosniff`. `GET /snapshots/{id}/export` renders a frozen version under
the same policy. `GET /render` is a JSON preview for the
interface, masked like the export unless the policy is `reveal` (show HTML only in a sandboxed frame).

Masked reports apply structured redaction to captured JSON evidence. A
JSON or JSON-looking body that cannot be parsed, for example because the
stored excerpt was cut short, is omitted with an explanation. Masking also applies to the
report version, download filename and Word title. PDF prints the same
masked HTML as the HTML export.

## REST

Paths are under `/api/v1/reports`.

| Route | Body / query | Response |
|---|---|---|
| `GET` | | `[ReportSummary]` newest change first |
| `POST` | `ReportCreate` (above) | `201 Report` |
| `GET /templates` | | `[{name, title, description, audience, required_meta, finding_hint, sections}]`, each section with its `hint` |
| `GET /{id}` / `PATCH /{id}` / `DELETE /{id}` | `{title?, audience?, branding?, meta?}` (only sent keys; `null` clears) | `Report` / `204` |
| `POST /{id}/status` | `{status, force?}` | `Report` |
| `POST /{id}/sections` | `{kind, title?, body?, included?, finding_id?, note_id?, evidence_flow_ids?, position?}` | `201 Section` |
| `PUT /{id}/sections/order` | `{section_ids}` (every id once) | `Report` |
| `PATCH /{id}/sections/{sid}` / `DELETE` | `{title?, body?, included?, note_id?, evidence_flow_ids?}` | `Section` / `204` |
| `POST /{id}/sections/{sid}/refresh` | | `Section`: title from the finding, newly linked evidence added |
| `GET /{id}/sections/{sid}/revisions` | | `[{id, title, body, actor, written_at, created_at}]` newest first |
| `POST /{id}/sections/{sid}/revisions/{rid}/restore` | | `Section` with the version's title and body |
| `GET /{id}/comments` | `section_id`, `resolved` | `[Comment]` oldest first |
| `POST /{id}/comments` / `PATCH /{cid}` / `DELETE /{cid}` | `{body, section_id?}` / `{body?, resolved?}` | `Comment` / `204` |
| `GET /{id}/validate` | | `{ok, errors, warnings}` |
| `GET /{id}/render` | `format`, `view` | `{format, view, content, checksum, size}` |
| `GET /{id}/export` | `format`, `view`, `reveal`, `force` | file |
| `GET /{id}/snapshots` / `POST` / `GET /{snid}` / `GET /{snid}/export` | `{label?}` | `[SnapshotSummary]` / `201 Snapshot` (with `markdown`) / file |

`Report` is the summary (`locked`, `section_count`, `finding_count`,
`open_comments`, `snapshot_count`, ...) with `sections`; each section
carries its resolved `links` and, for a finding section, `finding:
{id, exists, title, severity, status, cvss_score}`.

## Events

`report.updated` `{action, report}` with the summary (never section or
comment text); actions `created`, `updated`, `section_created`,
`section_updated`, `section_deleted`, `sections_reordered`,
`comment_created`, `comment_updated`, `comment_deleted`,
`snapshot_created`, `status_changed`. `report.deleted` `{id}`.

## MCP

`report_templates`, `report_list`, `report_get`, `report_create`,
`report_section_add`, `report_section_update` (with `append`),
`report_section_revisions` (read), `report_comment_add`,
`report_validate`, `report_render`, `report_status` (review, final,
reopen; `reports.update`) and `report_export` (`reports.export`). Writes record
`actor: agent` / `author: agent`; every result goes through the MCP
redaction policy (`reveal_secrets` where allowed); text holding a
redaction placeholder is refused. Snapshots, reorder, refresh, resolving
comments and delete have no tools.

## Limits

`app/core/reports/limits.py`: 500 reports per workspace, 300 sections per
report, 256 KiB per body, 200 findings and 50 notes per report, 20
evidence requests per finding, 2,000 comments, 200 snapshots, 200
characters per detail.

## Interface

**Reports** under **More** (`G R`, also in the command palette); `?report=<id>`
opens a report, and `?finding=<id>` starts one on that finding (**Write
report** on a finding does this). Code: `views/ReportsView.vue`, `components/reports/`,
`stores/reports.ts` (list, open report, sections), `stores/reportReview.ts`
(comments, validation, snapshots), pure helpers in `utils/reports/`
(tested in `reports.spec.ts`).

- **Home.** Every report, newest change first, with its status, what
  is left to finish and the relative time, then **Start another**: the
  templates. Right click a report (or Shift+F10): Open, Rename in place
  (F2; not when final), the status move that needs no validation, Export
  technical view (Markdown, HTML, PDF), Attach to conversation, and
  Delete (Del), confirmed in the row. An open report is a page of its
  own, so Back returns here.
- **New report.** A dialog in two steps. Step one: the templates, each
  with what it is for and the sections it starts with (arrows move,
  Enter or double click continues). Step two: the findings, most severe
  first, with search, a chip per severity that selects or clears all of
  it, and "Select shown"; false positives and duplicates are flagged as
  blocking. **Evidence** on a chosen finding lists the requests linked to
  it, all picked at first: unpick the ones the report should leave out.
  Then the title (the template's when empty), the details with the
  template's required ones first (version `1.0` by default; dates
  checked, end after start), automatic evidence, and notes to embed.
- **Header.** Back to Reports, the status with its next moves (submit
  for review, back to draft, finalize, reopen), how many things are left
  to finish (opens the validation panel), Preview (technical or
  executive), ⋯ (details, comments, snapshots, delete) and Export. The
  title is written in place on the page.
- **Finalize.** Always confirmed: it locks the report and stores a
  snapshot. With blocking errors the dialog lists them (each leads to
  its fix) and offers Fix first; "Finalize anyway…" needs a second,
  explicit click before it forces.
- **Contents.** The sections in order beside the document, findings set
  in under their overview with a severity colour; the one in view is
  marked, and a dot says validation has something for it (red when it
  blocks the export). Click
  one to go to it. Drag a row or press Alt+Up/Down to reorder (shown at
  once, undone if refused). "+" adds a section of any kind, or a finding
  not yet in the report. Right click a section (or Shift+F10): Open,
  Attach to conversation, Include or Exclude, Refresh from the finding
  (finding sections), Move up or down, Delete; a final report offers
  only Open and Attach.
- **Document.** Every section on one page, written in place. The body is
  the notes' live Markdown editor (`[[` link suggestions, `/` blocks,
  selection toolbar), and an empty section shows the template's hint in
  grey; edits save 0.7 s after typing stops (only changed fields),
  Ctrl/Cmd+S saves at once, and text changed elsewhere is adopted only
  while nothing is unsaved. A section's own validation issues sit under
  its title. Generated sections say what follows the text; an embedded
  note links to Notes.
- **Finding.** Read live: severity, status, CVSS as stored, CWE /
  CVE, asset, description, then steps to reproduce (a raw request or
  curl as code, as the report renders it) and remediation on demand,
  and the evidence requests (method, host, path, status; each opens in
  History; deleted ones marked). Refresh takes the title from the
  finding and adds newly linked requests. Rejected and unconfirmed
  findings are called out; a deleted finding shows as missing.
- **Final reports** say since when they are locked, still take comments,
  can be reopened as a draft, and show every section read-only.
- **Side panel.** Validation: a verdict, then errors and warnings naming
  their section; clicking goes to the section, the details, the
  comments, or adds a missing section. Comments: on the open section,
  the report, or all; Ctrl/Cmd+Enter posts, resolve or reopen, delete in
  place, agent comments marked, resolved ones hidden unless shown.
  Details: client, program, tester, dates, version (required ones
  marked, missing ones flagged), organisation, accent colour (`#rrggbb`
  only, with a swatch and picker) and footer, checked as typed and saved
  with the button or Enter; read-only while final.
- **Preview.** `GET /render?format=html` in the chosen view, in an
  iframe with `sandbox=""` (no script, no same origin), on top of the
  page's own no-script policy; size and checksum shown; it follows
  changes.
- **Export.** Markdown, the HTML page, or PDF through the print dialog
  (the HTML export printed from a hidden frame that runs no script), in
  the chosen view, under the export redaction policy (masked unless the
  policy lets the user include credentials and they chose to). A 409
  with validation errors lists them with "Export anyway"
  (`force=true`). The file name comes from the answer; a toast says
  whether credentials were masked and the start of the checksum.
- **Snapshots.** A docked panel: take one with an optional label; the
  list shows number, reason (Manual, Final), label, time, size, finding
  count and checksum; View shows the snapshot's HTML export (masked) in
  a `sandbox=""` frame; Export as Markdown, HTML or PDF.
- **Realtime.** `report.updated` keeps the list and counts current,
  reloads the open report when someone else changed it, re-validates
  shortly after any change, and reloads comments and snapshots on their
  actions; `report.deleted` drops it.

## Not yet

Adding a finding to an existing report from the Findings page; logo
images in branding (text branding only); showing attached images inside
the report (files are listed by name and checksum); external submission.
