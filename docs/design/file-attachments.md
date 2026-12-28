# Design: File attachments

Status: **available** (Phase G). Files attached to findings and reports as
evidence (`../files/index.md`).

A finding or a report often rests on a file: a response dump, a
screenshot, a script that reproduces the issue. Attaching links the
file to the object without copying its bytes, and pins the revision
that was evidence, so later edits never change what a finding showed.

## The record

One table, `file_attachments`:

| Column | Meaning |
|---|---|
| `workspace_id` | The workspace of the file and of the object |
| `file_id` | The file; set to null when the file is deleted for good |
| `object_kind` | `finding` or `report` |
| `object_id` | The object's id; no foreign key, like report sources |
| `revision` | The file revision pinned as evidence; null for a note's file, whose history is the note's |
| `name`, `size`, `sha256`, `mime` | What the file was when attached, kept after the file goes |
| `note` | Optional text, up to 200 characters ("response with the token") |
| `actor`, `agent_id`, `created_at` | Who attached it and when |
| `app_version` | The Phantom version that attached or last pinned it |

A file is attached to an object at most once: attaching it again pins
the current revision instead (`repinned`).

## Redacted copies

An evidence file is never edited to hide something. **Save a redacted
copy** (file menu, text and Markdown files) writes a new file next to it,
`<name> (redacted).<ext>`, with credentials masked by the redactor that
exports use; the original keeps its text, revisions and SHA-256. The copy
records `source = redacted` and `origin = file:<id>`, and the result says
whether anything was masked. JSON is masked field by field, including
nested values; JSON Lines uses the same rules for each line. When the
same key appears more than once in an object, the masked copy keeps the
last value and applies redaction to it. Review the copy before sharing.
The user can create a copy via `POST /files/{id}/redacted-copy`.

For captured HTTP exchanges, use [HAR export](../guides/proxy/har.md) to
apply redaction to individual headers, URLs and bodies.

## Rules

- **Same workspace.** The file and the object must be in the workspace of the
  route; anything else reads as not found.
- **No copies.** The pinned revision keeps its bytes because revision
  retention never drops a pinned revision. It does not count toward the
  per-file revision bounds, so a pin cannot push other history out.
- **Deleting the file.** Trashing or archiving changes nothing.
  Deleting a file for good is allowed and keeps the attachment rows with
  `file_id` null: the object still shows the name, size and SHA-256 that
  were evidence, marked deleted.
- **Final reports.** A final (locked) report's attachments cannot be
  added, changed or removed until it is reopened.
- **Deleting the object.** Its attachments go with it; the file stays.
- **Report snapshots** are frozen documents and never change when an
  attachment or a file does; they store a finding's evidence files as
  they were.
- **Permissions.** Agents need `files.update` and the object's update
  grant (`findings.update`, `reports.update`) to attach or detach;
  reading attachments needs the object's read grant. File contents never
  travel with an attachment.

## REST

| Method | Route | Does |
|---|---|---|
| GET | `/attachments?kind=&object_id=` | Files attached to one object, newest first |
| POST | `/attachments` | Attach `{file_id, kind, object_id, note?}`; 201, or 200 when re-pinned |
| PATCH | `/attachments/{attachment_id}` | Change the note, or `repin: true` |
| DELETE | `/attachments/{attachment_id}` | Detach |
| GET | `/files/{file_id}/attachments` | Where a file is attached |

Events: `attachment.updated` (`action`, `attachment`) and
`attachment.deleted` (`id`, `kind`, `object_id`).

## MCP

`file_attach`, `file_detach` and `file_attachments` (by object or by
file), with the same checks.

## Interface

- **Finding inspector**: an Evidence files section listing attachments
  (icon, name, pinned revision, size, the note, "changed since" when the
  file has a newer revision, "deleted" when purged) with a right-click
  menu (open, open the pinned revision, re-pin, edit note, detach), and
  Attach file… opening a file picker of the workspace.
- **Report Studio**: the same section in the side panel's Files tab;
  read-only while the report is final.
- **File inspector**: Attached to, listing findings and reports with a
  right-click menu (open, re-pin, copy SHA-256, detach), and Attach to…
  searching the workspace's findings and reports; a final report is listed
  but cannot be picked. The file menu's Attach as evidence… opens it.
- **Rendered reports**: a finding section lists its files under
  Evidence files (name, pinned revision, size, SHA-256, note) as
  pinned; snapshots store them with the document, and they count as
  evidence for `no_evidence`.
