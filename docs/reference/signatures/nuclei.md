# Nuclei templates

**Signatures**, the upload button: choose one Nuclei template (`.yaml`)
or a `.zip` of them, such as a download of a template repository.
Phantom reads the file, stores nothing yet, and says what would come in
and what would be left out, and why. **Import** adds them as signatures
in the group **Nuclei**, which you can read, edit and turn off like your
own.

A template is written out in Phantom's own format so that it sends the
same requests and matches the same answers. One that cannot be written
exactly is left out; it is never imported to do less than it promises.

## What comes in

HTTP templates with `path` or `raw` requests, payload lists in the
template, word, regex, status, size, text-only binary and DSL matchers,
regex, header, JSON path and XPath extractors, variables and helper
functions, conditions on earlier answers (`status_code_1`) within one
request block, and HTTP callbacks (`interactsh-url`, which needs
[an address for callbacks](../../guides/oob.md)).

An extractor that has no equivalent is dropped, since it only adds to the
evidence. Matching in headers ignores case. Random values are chosen once,
at import.

## What is left out

DNS, network, headless, code and file templates, `flow`, payloads read
from files, values passed from one request to the next, requests to
another host or port, DNS callbacks, and functions, patterns or settings
Phantom does not have. Each reason opens to show files it applies to.

## On and off

Signatures that are on run in every scan with signatures, so the dialog
says how many requests the new ones send to each address. A file with
more than 100 new templates starts with **Turn the new ones on**
unticked. Templates tagged `intrusive`, `dos`, `bruteforce`, `fuzz` or
`default-login`, and those that send more than 200 requests, always start
off.

To change many at once, search or filter the list, then use the dots at a
group's heading (or right click it): turn on, turn off or delete all it
lists.

Importing a file again updates the templates that changed, keeps whether
each is on, and keeps the earlier text in its
[history](./index.md#history). An id that another signature uses is left
out. Limits: 50 MB, 20,000 files, 500 KB each. Check the licence of the
templates you import.

## A folder, and Jaeles

A script in the backend folder converts a whole folder of Nuclei and
Jaeles templates to files, and can add them to the library:

```
python -m scripts.convert_templates SOURCE OUTPUT
python -m scripts.convert_templates SOURCE OUTPUT --install
```

It takes more Nuclei templates than the upload does: payload lists in
files, a `flow` that only chains HTTP steps, and matchers on `body_2`.
Every step of a chain is sent, and it is reported only when all of them
matched. What differs from the original is in a signature's
`limitations`; `report.json` in OUTPUT lists what was left out and why.

New signatures start off; `--active` turns on those that do not change,
load or fuzz a target. They are in the groups `nuclei` and `jaeles`.

## REST

User only: agents and requests with agent headers are refused.

| Route | Purpose |
|---|---|
| `POST /signatures/import?dry_run=&active=` | Multipart field `file`; answers counts, `refused` by reason and the first templates |
| `POST /signatures/bulk` | `{ids, action}` or `{match, action}` with `on`, `off` or `delete`; `match` is `{search, kind, group}` as the library shows it |
