# Findings

A finding is a security issue you can stand behind: what is wrong, where,
how severe it is, how to reproduce it, how to fix it and what proves it.
Findings are recorded per target, triaged through a fixed set of states,
and are the building blocks of every report. This guide covers how
findings are created, triaged and connected to the rest of the research.

## Where findings are read

There is no separate page of findings. A finding is read where it
belongs: on its target's page, in the scan that found it, and among the
open findings of the Overview; a link to a finding opens it on its
target. Export, import, duplicate candidates, changes to many findings
at once and observations are reached through REST and MCP.

## Where findings come from

- **Manually**, on a target's page or from the command palette, or with
  `POST /api/v1/findings`. You choose the target and
  write the title, severity, description, affected URL and parameter,
  proof of concept, remediation, CVSS score, CWE and CVE.
- **From a request you are looking at**: a request's menu in History,
  **Create finding from the last send…** in the Repeater's ⋯ menu, or the
  Comparer. The request comes with the finding as evidence.
- **From a scan.** When a signature matches during a [scan](./scans.md),
  the signature engine records a finding with the signature's name,
  severity, description, remediation and CWE, the first matching URL
  (without its query string) and the evidence described below. The
  finding keeps a link to its scan and its signature; deleting the scan
  keeps the finding.
- **From an agent**, through the `finding_create` MCP tool, under the
  `findings` grant. An access control finding (an IDOR, for example) is
  saved as **tentative** unless one of its linked requests was answered to
  two different accounts: one account reading an address may be reading its
  own data.

For information disclosure (CWE-200), the finding describes the evidence
from the specific built-in check. A PHP diagnostics page, server status
page, API description or management index alone cannot establish that a
credential leaked. Only the credential check uses the credential label.
Phantom corrects the old generated wording when reading affected scan
findings, leaving reviewer edits, raw observations and snapshots intact.

## Fields

Whichever way a finding arrives (by hand, by an agent, from a scan or an
import), its fields take one form: a title without stray whitespace,
a severity and status from the lists below, CWE and CVE ids in their
standard spelling, a source and a confidence. The assets a finding
affects come from the asset inventory, which links each finding to its
host and URL when it syncs.

| Field | Notes |
|---|---|
| `target_id` | The target the finding is about; deleting the target deletes its findings |
| `title`, `description` | What the issue is, where, and what an attacker can do with it |
| `severity` | `info`, `low`, `medium`, `high` or `critical`; left out with a CVSS vector, it follows the score |
| `status` | Triage state, see below |
| `affected_url`, `affected_parameter` | Where it is |
| `poc` | Proof of concept: the steps or request that reproduce it |
| `remediation` | Specific, testable steps to fix it |
| `cvss_vector`, `cvss_score`, `cvss_version`, `cvss_source` | Severity scoring, see below |
| `severity_rationale` | Why this severity: the evidence and impact it rests on |
| `assignee` | Who works on it: a name, up to 80 characters |
| `is_duplicate`, `duplicate_of_id` | Merged as a duplicate of that finding, see Duplicates |
| `cwe_id`, `cve_id` | Classification: `CWE-79` and `CVE-2024-12345` (other spellings of a number are read as these; anything else is refused) |
| `confidence` | How sure the evidence is: `tentative`, `firm` (default) or `certain`; changes are in the history |
| `source` | How the finding arrived, never changed: `scan`, `manual`, `agent` or `import` |
| `evidence` | Signature matches, for engine-produced findings |
| `bounty_amount` | The reward, once known |
| `scan_id`, `signature_id` | Origin, for engine-produced findings |
| `reported_at` | Set the first time the finding is marked reported, and kept if it is reported again |

## Severity scoring

A finding can carry a CVSS base vector. Its **CVSS** row under **Details**
shows the score, the vector, its version and where the
score came from:

- **v3.1**: pick the eight base metrics and the score is computed from
  the vector with the specification's weights and round-up, in the
  interface as you pick and again on the backend when saved
  (`cvss_source: computed`). A score sent with a v3.1 vector must match
  the computed one, or the change is refused.
- **v4.0**: pick the eleven base metrics and the score is computed with
  the specification's macro-vector method, in the interface and again
  on the backend (`cvss_source: computed`). Threat (`E`) and
  environmental metrics (`CR`, `IR`, `AR`, `MAV` to `MSA`) can follow
  the base ones and take part in the score; unset ones count as the
  worst case, as the specification says. Supplemental metrics are kept
  in the vector and never change the score. A score sent with a v4.0
  vector must match the computed one.

The finding's severity follows the score by itself (low below 4, medium
below 7, high below 9, critical from 9), unless a severity is sent with
the vector. Through
REST, send `cvss_vector` in a create or
`PATCH`; `cvss_vector: null` removes the vector and score. A
`cvss_score` without a vector is still accepted as a plain note, with no
version.

### CVE enrichment

When a finding names a CVE, its overview shows published data about
that CVE, beside your own score:

- **CVSS 4.0 and 3.x from NVD**, with their vectors;
- **EPSS**: the probability that the CVE is exploited in the next 30
  days, and its percentile among all CVEs;
- **CISA KEV**: whether CISA lists the CVE as known exploited, since
  when, and whether ransomware uses it.

This data describes the CVE, not your finding: it never replaces the
finding's score or severity, and a finding without a CVE gets none. It
is read once a day and kept per CVE, so findings that name the same CVE
share it. **Refresh** reads it again. If one source cannot be reached,
the others are still shown and the missing one is named; EPSS and KEV then
come from the local copy in **Settings › CVE library**, once you downloaded
it. Fetching is
for you only; agents see what was already read
(`GET /findings/{id}/cve?refresh=`).

### What is new

An update of the CVE library (**Settings › CVE library**) also reads the
CVEs NVD published in the last 30 days, with severity and CVSS score.
NVD answers slowly to everyone without a key, so an update takes a few
minutes. `GET /cves/recent` and the agent tool `cve_recent` say how many
there were in the 7 and 30 days before that reading, and list the latest,
those of a technology in your inventory first.

A technology is matched by the product the CVE's publisher or NVD names,
not by its version: use **Check versions…** on a target to compare
versions. NVD is told only the dates; the inventory is compared on this
machine. When NVD cannot be read, the exploited and scored CVEs are still
updated and the new ones stay as they were, with the date they are from.

## Remediation

When a finding is validated or reported, it gets a **remediation due
date** from its severity, unless it already has one:

| Severity | Due in |
|---|---|
| critical | 7 days |
| high | 30 days |
| medium | 90 days |
| low | 180 days |
| info | no date |

Change the date under the finding's **Details**, or with `remediation_due`
on `PATCH /findings/{finding_id}`. An open finding past its
date is **overdue**: it is marked in its panel, and
`GET /findings?overdue=true` lists them.

### Risk acceptance

When a finding will not be fixed in time for a good reason, **Accept
risk…** records an exception: why, who approved it, and until when (after
today, at most a year away). While it is in force the finding is not
overdue; when it ends, the finding counts again and its panel says the
acceptance ended. **Revoke** ends it early. Accepting and revoking are
recorded in the finding's history and are yours only; agents can read
whether a risk is accepted but cannot accept or revoke one.

## Standards

A finding with a CWE shows the standards it relates to, in its panel and
under its references in report exports:

- the **OWASP Top 10:2021** category whose published CWE list includes
  it (for example CWE-79 is A03:2021 Injection);
- for categories that name an attack type of **PCI DSS v4.0 requirement
  6.2.4** (injection, access control, cryptography, business logic, data
  structures), that requirement with the related attack type.

These are cross-references that help readers place a finding. A mapping
says which category a weakness belongs to; it never states that anything
is compliant or certified, and the export words it as "Related".
Findings without a CWE, or with one outside the lists, show none.

## History

Every change of a finding's status, severity, CVSS or severity rationale
is kept with the values before and after and who made it (user or agent;
bulk triage too), under **History** with the recorded, reported and
last-updated times, newest first (`GET /findings/{id}/history`, MCP
`finding_history`). A change to the same value adds nothing; the
history is deleted with the finding.

**Re-test**, in the row menu and the inspector, sends the finding's recorded
request again under the scope and testing rules, and says whether the
recorded proof came back (`POST /findings/{id}/retest`). The outcome is kept
in History; the status stays yours to set, because an answer that changed is
not proof of a fix. **Scan the target again…** starts a new scan instead. If the issue is back after it was resolved,
set it to `reopened`. Remediation steps are kept under **How to fix it**.

## Import and export

**Export** downloads the findings the severity,
status, assignee and search filters select (the backend search matches
title and URL) as JSON, CSV or SARIF 2.1.0, under the export redaction
policy: `redact` masks credentials in every text (title, description,
PoC, remediation, URL, parameter, evidence), `reveal` keeps them, `ask`
needs a choice per export. CSV cells a spreadsheet would run as a
formula start with `'`. `GET /findings/export?format=&severity=&status=
&assignee=&search=&target_id=&reveal=`; headers `X-Phantom-Redacted`
and `X-Phantom-Entries`.

Before anything is written, an export can be reviewed. The review shows how many
of the selected findings carry credentials, of which kinds (bearer token,
cookie, password, ...), in which fields, and which findings they are.
A masked export says that these will be masked. An export as recorded,
when the policy allows it, names how many credentials will leave the
machine and needs an explicit tick before it runs
(`GET /findings/export/review` with the export filters; nothing is
exported).

**Import** reads the same formats: send the content with a default
target, preview (nothing is saved), then import. Every row needs
a title and a target: its `target` column (an identifier of this workspace),
else the host of its URL, else the default target; targets are never
created. Rows whose duplicate key matches a finding already in the workspace
are counted and not created again, so importing an export changes
nothing. `POST /findings/import` `{format, content, target_id?,
dry_run}` (at most 5 MB and 5,000 rows) returns rows, valid, created,
existing, the skipped rows with reasons and a preview. Import and export
are user actions.

### Results of other scanners

**Import** also reads the results of two scanners you ran yourself:

- **Nuclei**: JSON lines (`-jsonl`) or a JSON list. Each result becomes
  a finding with the template's name, severity, CWE, CVE, CVSS vector
  and remediation.
- **ZAP**: the traditional JSON report. Each instance of an alert
  becomes a finding (at most 50 per alert) with its parameter, the
  confidence ZAP gave it, and the evidence. Alerts ZAP marked as false
  positives are left out.

The format is detected from the file. Each finding keeps where it came
from: its source is `import:nuclei` or `import:zap`, and its description
names the template, matcher or rule. A result whose URL is outside the
workspace's scope is refused with the reason and never imported: another
tool's output never widens what you may test. Phantom only reads these
reports; it does not run the tools.

### Mapping

JSON (`{findings: [...]}` or a list) and CSV (one header row) use the
same columns: `id`, `target`, `title`, `severity`, `status`,
`cvss_score`, `cvss_vector`, `cwe_id`, `cve_id`, `affected_url`,
`affected_parameter`, `description`, `remediation`, `poc`, `assignee`,
`created_at`. JSON exports also carry `signature` and `evidence`. On
import, column names ignore case, spaces and dashes; unknown columns are
ignored; `severity` defaults to `info`, `status` to `new`; `cwe_id`
accepts `79`, `cwe-79` or `CWE-79`; a CVSS vector is checked as when
recording by hand.

| Phantom | SARIF 2.1.0 (export) | SARIF (import) |
|---|---|---|
| title | `message.text`; the rule's `shortDescription` | `message.text`, else the rule's short description |
| signature, else title | `ruleId` and a rule in `tool.driver.rules` | `ruleId` named in the description |
| severity | `level`: critical and high `error`, medium `warning`, low and info `note`; `properties.severity` | `properties.severity`, else `properties.security-severity` (9+ critical, 7+ high, 4+ medium, above 0 low), else `level` (`error` high, `warning` medium, `note` low, `none` info) |
| affected_url | `locations[0].physicalLocation.artifactLocation.uri` | the same |
| cwe_id | rule tag `external/cwe/cwe-79`; `properties.cwe_id` | `properties.cwe_id`, else a rule tag with a CWE number |
| id, target, status, CVSS, CVE, parameter, assignee | `properties` | `properties` (Phantom exports) |
| stable identity | `partialFingerprints["phantomStableId/v1"]` | — |
| description | `message.markdown` | `Imported from TOOL, rule RULE.` |

**Baseline comparison.** Every exported result carries a stable fingerprint
in `partialFingerprints` built from the finding's source, its URL without
query values, its parameter and its weakness class, so the same weakness
keeps the same fingerprint from one scan to the next. Pass `baseline_scan_id` to the SARIF export (`GET
/findings/export?format=sarif&baseline_scan_id=<id>`) and every result is
marked `new` or `unchanged` against that earlier scan's findings, so a
continuous-integration pipeline fails only on what the baseline did not
already hold. Tools that read SARIF
(such as GitHub code scanning) use these fingerprints to track a finding across
runs and close it when it is fixed.

**Source code results.** A result that points at a file (CodeQL, Semgrep and
other static analysers) differs: the place is `file:line`, the title is the
rule, the message goes to the description, and the snippet and data flow to
the proof of concept. Severity falls back to the rule when the result states
none. These findings are **tentative**, because code alone does not show that
a weakness can be reached; results suppressed in the tool are left out. Choose
the default target they belong to.

### Source code

A target's **More › Check source code…** takes a zip of a project (at most 30
MB) and looks for three things: **secrets** left in its files, **unsafe use
of input** in its Python, PHP, JavaScript and Java code and **libraries**
with known vulnerabilities in its lock files. The archive is read in memory:
it is not kept, unpacked to disk or run, and the code never leaves your
computer. Choosing a file previews what it found before anything is saved.

When the code names its own routes in a way the check recognises — Python
with a Flask or FastAPI decorator (`@app.route(...)`, `@app.get(...)`,
`@router.api_route(...)` with a literal `methods=`), or JavaScript/
TypeScript with a call on an Express app or router made in the same file
(`const app = express(); app.get('/path', handler)`) — it also compares
them against what a scan or the proxy has already reached on the chosen
target, and notes a route not yet reached or an endpoint that answers but
matches no route in the code. A route named dynamically, a decorator or
call this does not recognise, an Express router received only as a
function's own parameter, and every other language are left out rather
than guessed at; the note says nothing at all when no route was read, so
silence never reads as full coverage.

The same checks run on a Git repository, from the modal's **Git repository**
tab: add one inline, pick a branch, tag or commit, and it previews before
saving, the same as a zip. The repository is cloned bare and without a
working tree into a throwaway folder that is deleted once the ref is read,
so no hook, build step or other file of it ever runs. Behind the scenes,
`POST /code-sources` saves a repository and `POST /code-sources/{id}/check`
reads one ref of it exactly like an uploaded zip. A branch or tag is also
resolved to the one commit it names at the time of the check, and a finding
read from that code cites it, since a branch can move later and a report
should say exactly what was read.

For scripts, the evidence of a finding from the code (`evidence.code`) holds
its `file` and `line` as fields of their own, also when it came from a SARIF
report. With several lines, `line` is the first. A vulnerable package has
neither, and findings made before this have only `place`.

When the weak function itself serves one route the check recognises,
`evidence.code.route` holds its `method` and `path`; one that serves several
has the list in `evidence.code.routes`. A helper, an inline handler and a
name two functions of the file share get neither. The path is the one written
next to the function: a prefix added where a blueprint or router is mounted
is not in it, so such a route is not matched to the address it was reached
at, and could match another route that really has the short path. A name in
the address that does not look like an identifier (`/users/alice` for
`/users/{id}`) is not matched either.

A repository is reached over HTTPS or SSH. An HTTPS one takes a username and
a token or password, for a private repository, sent as HTTP Basic. An SSH
one — `ssh://user@host/path`, or the scp-style `user@host:path` — takes a
private key instead. Either credential is kept encrypted with the
configuration key and never shown again; a credential for the wrong
transport (a private key on an `https://` URL, say) is silently ignored,
so give the one that matches the URL.

The first time an SSH repository is checked, Phantom asks the host for its
key (`ssh-keyscan`) and pins it to that repository — trust on first use.
Every later check verifies the connection against that same pinned key and
refuses to proceed if it ever changes, rather than silently trusting a new
one; a repository added over HTTPS has no host key to pin. Only the key
itself ever reaches disk, in a throwaway file deleted with the clone.

- Known credential formats (private keys, AWS, GitHub, GitLab, Slack, Stripe,
  Google and OpenAI keys, JWTs) and random-looking values given to a name such as
  `password` or `api_key`.
- One finding for each secret in a file, with its lines. Only its first and
  last characters are kept. A secret in a test is reported as info.
- In Python, a value from a request is followed inside each function, and
  into a plain function of the same file it is passed to, to a call that
  must not receive it as is: SQL built from text, a shell command,
  `eval`, unsafe deserialization, a file path, an outgoing request, a
  template, a redirect, an LDAP search filter (`search_s`, `search_ext_s`;
  LDAP injection), an XPath query (an `.xpath()` call, as in `lxml` or
  Scrapy; XPath injection), or XML parsed with `lxml` (`etree`/`objectify`
  `fromstring`, `XML`, `parse`), whose parser resolves entities and loads
  DTDs by default (external-entity injection); the safe stdlib `xml` parser
  of the same name is told apart by the import and not reported. A call
  like `helper(request.args["q"])` walks `helper`'s own body with its
  matching parameter seeded as tainted, across as many such calls as it
  takes to reach the dangerous one; a method call (`self.helper(...)`) and
  a value forwarded through `*args`/`**kwargs` are not followed, so this
  covers a plain function calling another plain function, not every way
  code can hand a value on. A value converted with `int`, checked against a
  list or passed through a function Phantom does not know is dropped, so
  what is reported is usually real and a weakness that spans more than this
  is missed.
- In PHP the same is done for each function, method and page, also for
  `include`, for output into the page (cross-site scripting) and for a
  template built from request data at run time (`Twig\Environment::createTemplate`,
  or a Smarty `display`/`fetch` on a `string:` or `eval:` resource; template
  injection), and for XML parsed with entity or DTD loading turned on
  (`simplexml_load_string`, `DOMDocument::loadXML`/`loadHTML` with
  `LIBXML_NOENT` or `LIBXML_DTDLOAD`; external-entity injection), and for an
  LDAP search filter (`ldap_search`, `ldap_list`, `ldap_read`; LDAP
  injection), and for an XPath query (`SimpleXMLElement::xpath`; XPath
  injection). A call like `helper($_GET['q'])` to a plain function the file
  defines at top level walks `helper`'s own body with its matching
  parameter seeded, the same cross-function follow Python gets; a method
  call (`$this->helper(...)`), a value passed through `...$values`, and a
  name declared more than once at the top level are not followed. Phantom
  remembers what an escape is for:
  `htmlspecialchars` makes a value safe for the page, not for SQL. A cookie or
  a header written into the page is not reported, since another site cannot
  set it. Blade, Twig and other template files are not read.
- In JavaScript and TypeScript, two kinds of input are followed. In the
  browser, what the address, the referrer, a cookie or storage holds is
  followed to `innerHTML`, `document.write`, `eval`, a jQuery call or
  `location` (DOM-based cross-site scripting and open redirect). On a server,
  `req.query`, `req.body`, `req.params`, `req.headers` and `req.cookies` are
  followed to a shell command, `eval`, a file path, a database query, an
  outbound request (`fetch`, `axios`, `http`; server-side request forgery),
  an unsafe deserialiser (`unserialize`), a run-time template
  (`nunjucks.renderString`, `ejs.render`; template injection), a `libxmljs`
  parse (`parseXml`, `parseXmlString`) told to resolve entities with
  `noent` or `replaceEntities` (external-entity injection; the plain parse,
  off by default, is left alone), an XPath query (`document.evaluate` or the
  `xpath` package's `select`; XPath injection) or the
  response. An escape for the use it reaches (`encodeURIComponent`,
  `DOMPurify.sanitize`, `textContent`) or a conversion clears it. A call like
  `helper(req.query.id)` to a plain function or a named arrow the file
  defines at top level walks `helper`'s own body with its matching
  parameter seeded, the same cross-function follow Python and PHP get; a
  method call (`this.helper(...)`, `obj.helper(...)`), a rest or
  destructured parameter, and a name declared more than once at the top
  level are not followed. Built and minified bundles are not read; import
  their source maps or original code.
- In Java, a parameter bound to the request (`@RequestParam`, `@PathVariable`,
  `@RequestBody`, `@RequestHeader`, `@CookieValue`) or what a request object
  yields (`request.getParameter`, `getHeader`, `getQueryString`, `getReader`)
  is followed to a query (`Statement.executeQuery`, `createQuery`, a
  `JdbcTemplate` call), a shell command (`Runtime.exec`, `new ProcessBuilder`),
  a file path (`new File`, `Paths.get`), a redirect (`sendRedirect`), the
  response writer, a script engine (`eval`), an expression language (SpEL or
  OGNL `parseExpression`, an OGNL or MVEL call), a template engine (a
  Velocity `evaluate`, or a FreeMarker `new Template` built from the request,
  through a `StringReader` and other wrappers; template injection), an outgoing request
  (`new URL`, a `RestTemplate` call), an unsafe deserialiser
  (`new ObjectInputStream`, `new XMLDecoder`, `XStream.fromXML`, a SnakeYAML
  `load`) or an XML parser that resolves entities (a `DocumentBuilder`,
  `SAXParser`, `SAXReader`, `SAXBuilder` or JAXB `Unmarshaller` `parse`,
  `read`, `build` or `unmarshal`; external-entity injection), recognised by
  the parser's type, so a plain `parse` or `read` on anything else is left
  alone. An escape
  (`HtmlUtils.htmlEscape`, `Encode.forHtml`), a number (`Integer.parseInt`) or
  a parameterised query clears it.
- `node_modules`, `vendor`, `.git`, build output and files over 2 MB are left
  out. The preview says how much was checked and what was not.

Whether a secret still works is not checked. This is not a full code
review: for other languages and for flows across functions, import the SARIF
results of Semgrep or CodeQL.

### Dependencies

A **Check source code…** check also reads any lock file or bill of materials
in the project and checks its libraries for known vulnerabilities, as does
`POST /findings/import` on either by itself, with the `dependencies` or
`sbom` format (REST only, like the rest of finding import). A lock file —
`package-lock.json`, `composer.lock`, `poetry.lock`, `uv.lock`, `Cargo.lock`
or a `requirements.txt` with exact versions — names npm, Composer, PyPI or
Cargo packages. A bill of materials — a CycloneDX (`bom.json`, `*.cdx.json`)
or SPDX (`*.spdx.json`) document, found by its `bomFormat` or `spdxVersion`,
not by its file name alone — can additionally name Go, Maven, RubyGems and
NuGet packages, read from each component's own package URL; a component
with no package URL is left out rather than guessed at. Either way, [OSV.dev](https://osv.dev) is
asked about the packages found. Only package names and versions are sent,
never your code. A package from a folder or a Git repository, or one
a bill of materials names without a package URL, is skipped.

Each affected package becomes one finding with all its advisories and the
versions that fix them. It is **tentative**, because a version match does not
show that your application reaches the weak code. If OSV.dev cannot answer,
the import fails instead of reporting a clean project. The
[pipeline command](./ci.md) accepts the same files.

### Versions seen on a target

**Check versions for CVEs** on a target's page compares the software versions
Phantom has seen there (response headers, page markup) with NVD. Nothing is
sent to the target, and NVD is told only product names.

- One product version is one **suspected** finding with its CVEs, those CISA
  lists as exploited first when the CVE library is downloaded. It is a version
  match, not a test: a distribution may have fixed them without changing the
  version.
- NVD's version ranges are compared here. Records that name no version, and
  rejected or disputed ones, are left out.
- `Python/3.13` is not a full version, so it is not checked. The message says
  what was and was not checked.
- NVD allows only a few questions a minute. Its records of a product are kept
  for a day while Phantom runs.

## Duplicates

Findings are duplicate candidates when they are on the same target, are
the same weakness, point at the same URL (scheme and host case, a default
port, a trailing slash, query values and the fragment ignored; query
parameter names still count, except the affected parameter's own) and
name the same parameter. The weakness is
the CWE when both findings carry one, so a signature and the assistant
reporting one bug under different titles still group; without a CWE it is
the same signature, or the same title once case and spacing are ignored.
The key is computed the same way every time
(`app/core/findings/dedupe.py`); two recorded findings are never merged on
its basis alone.

A scan does not record a second finding for a weakness that is already
recorded in the same parameter of the same page. It confirms the one
that is there, adds its proof if there was none, and leaves the title,
description and severity a person or an agent wrote. When an agent
records something a scan already found, it is told which finding looks the
same. A new report says when two chosen findings look the same.

Candidates come in groups, each with its reason; the oldest finding is
kept unless another is chosen.
**Merge** marks a finding as a duplicate of the kept one: it keeps its
own data, its status becomes `duplicate`, and findings that pointed at
it point at the kept one, so a group is never more than one level deep.
A duplicate cannot be merged into. The inspector of a merged finding
says which finding it duplicates; **Split out** restores the status it
had before the merge (else `new`). Merges and splits are in the
history.

REST: `GET /findings/duplicates`, `POST /findings/{id}/merge`
`{into_id}`, `POST /findings/{id}/split`. Agents read candidates with
`finding_duplicates`; merging and splitting are user decisions.

## Assignment

For scripts and shared exports, a finding can carry the name of who works
on it (`assignee`, set through the API, `finding_update` or
`finding_batch_update`; an empty name unassigns). The interface does not
show it. `GET /findings?assignee=` (or `finding_list`) lists one name without
case, `-` the unassigned ones. Every change is in the history.

## Triage

| Status | Meaning |
|---|---|
| `suspected` | A lead that is not confirmed yet, such as a passive observation |
| `new` | Recorded, not looked at yet |
| `triaging` | Being investigated |
| `validated` | Confirmed as real |
| `reported` | Submitted to the program or client |
| `accepted` | Accepted by the program or client |
| `resolved` | Fixed |
| `reopened` | Was resolved, and a retest shows it is back |
| `duplicate` | Already known |
| `false_positive` | Not a real issue |
| `wont_fix` | Real, but will not be fixed |

A finding reads as one column, the same on a target
and a scan: its severity, what it is and where, then the **Proof** (what
was sent and what came back, with the payload marked, and the request
behind it), **What it means** and **How to fix it**, references, notes and
tags. Two folds hold the rest: **Details** (origin and CVSS) and
**History**. Its foot stays in sight and holds the status and confidence,
the next step and what else you can do: **Mark as validated** while the
finding is open, then **Write
report**, which starts a [report](./reports.md) with the finding already
chosen. ⋯ holds **Re-test**, **Scan the target again…**, **Write report…** before validation, **Mark
reported** and **Delete finding…**, and **Ask agent** puts a ready task
into the conversation. Every change is saved on the backend and reaches
other windows as an event.

The findings list is grouped by weakness, most severe first: one heading
per weakness and CWE, which folds, and a row for each place it was found.
A weakness in many places shows the first five; **Show more places** opens
the rest.
Right click a finding row (in a target's findings, or
Shift+F10 on it) to open it, set its status or severity, re-test it, scan
its target again, copy its link (`[[finding:id]]`) or URL, attach it to the agent
conversation, or delete it (Del), confirmed in the row.

**Bulk triage**: one request sets one status or severity on many findings
(`POST /api/v1/findings/batch` with `ids`, `status`,
`severity`, up to 500; agents: `finding_batch_update`). Marking them
reported records the report time of each once, as a single change does.

## Evidence bundle

**Evidence bundle** above the linked requests downloads one ZIP with
the finding and everything that backs it:

| File | Holds |
|---|---|
| `finding.json` | The finding's fields, as the finding export writes them |
| `evidence.har` | The linked requests and responses, oldest first |
| `captions.json` | Each request's caption, who linked it and when, and the SHA-256 kept at linking with whether the stored request still matches |
| `files.json` | The workspace files attached to the finding: name, type, size and SHA-256 (contents are not included) |
| `manifest.json` | Format, time, Phantom version, whether secrets were masked, and the SHA-256 of every file above |

The export redaction policy decides whether credentials are masked, as
for every other export (`GET /findings/{id}/bundle?reveal=`).

## Evidence

Engine-produced findings carry the signature's matches: up to 20, each
with the URL, method, status code, the payload or payloads used and the
values the signature extracted, plus the total number of matches and the
signature id. **Where it was found** shows them, and
**Copy as cURL** copies the request of a match.

For findings you confirm by hand, the evidence is the traffic itself.
In HTTP history, right click a request (or a selection) and choose
**Link to finding…**: search the workspace's findings, add a note on what
the request shows, and pick one. **Linked requests**
lists them with their request line, status, caption and who linked them.
Click a row to unfold it: switch between the request and the response
(credentials masked until revealed), **Copy as cURL** or **Open in
Proxy**. From the row menu, open it in HTTP history, **Edit caption**,
copy the URL, or unlink it (the request stays in the history). A request is linked once per finding (again updates the note),
at most 50 per finding; links go with the finding or the request. Agents
link requests with `finding_request_link`. REST: `GET|POST
/findings/{id}/requests` `{flow_id, note?}`, `DELETE
/findings/{id}/requests/{flow_id}`.

### Provenance

Evidence keeps where it came from. A finding records its source, who
made each change (history) and the Phantom version that recorded it
(`app_version`, on hover of Source). A linked request keeps who linked
it, when, the Phantom version and the SHA-256 of the whole exchange as
linked (method, URL, status, headers and bodies, length-prefixed); the
list compares it with the stored request (`intact`) and warns when they
differ. A captured request keeps its capture time. An attached file
keeps its name, size, SHA-256, type, pinned revision, who attached it,
when and the Phantom version.

A finding also keeps the workspace's scope as it was when the finding was
recorded: the scope version, the rules, and whether its URL was in scope
then (`scope_version`, `scope_rules`, `scope_in`). A later scope change
does not rewrite them, so a finding recorded out of scope stays marked
that way. The Where section shows it (rules on hover).

Requests also count as evidence when the finding's text or a note about
it references them (`[[flow:812]]`). In [Report Studio](./reports.md) a
finding section takes linked requests first, then referenced ones, and
cites them by reference, so the report always shows the stored request
and response, redacted under the export policy. Files (screenshots,
logs, response dumps) are attached under **Evidence files** with their
revision pinned ([Files](../files/index.md)), and notes attach through
the finding's annotation and `[[finding:id]]` references.

## Connections

- **Annotations.** Findings take tags, a bookmark and a Markdown note,
  like flows and targets ([Annotations](./annotations.md)). Deleting a
  finding deletes its annotation.
- **References.** `[[finding:3]]` in a note or report body resolves to
  the live finding and shows up as a backlink
  ([Research notes](./notes.md#references)).
- **Assets.** Findings feed the workspace's asset inventory with their
  affected hosts and URLs ([Asset Intelligence](./assets.md)).
- **Reports.** A report section stores only the finding's id. Its title,
  severity, status, classification, description, steps and remediation
  are read live, so fixing a finding fixes every draft that shows it; a
  final report freezes them in a snapshot ([Report Studio](./reports.md)).

## REST, events and MCP

| Operation | REST | MCP tool |
|---|---|---|
| List | `GET /api/v1/findings` (`severity`, `status`, `target_id`, `search`) | `finding_list` |
| Create | `POST /api/v1/findings` | `finding_create` |
| Read | `GET /api/v1/findings/{finding_id}` | `finding_get` |
| Triage or edit | `PATCH /api/v1/findings/{finding_id}` | `finding_update` |
| Delete | `DELETE /api/v1/findings/{finding_id}` | `finding_delete` |

Changes are announced as `finding.created`, `finding.updated` and
`finding.deleted` on the workspace's realtime channel. Agents need the
`findings` grant for the matching action, and results pass the user's
redaction policy ([Agent permissions](../agents/permissions.md)).

See [Data models](../reference/models/workspace.md#finding) for every stored field.
