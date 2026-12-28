# Scans

A scan runs a pipeline of engines against one target: the crawler maps
the application, then the reflected-input engine probes the parameters it
found for cross-site scripting, the security-header engine reads the
target's own response for missing protections, the database-injection engine
tests the parameters the crawl found for SQL injection, the open-redirect
engine tests them for a redirect to an unrelated host, the path-traversal
engine tests them for reading a file outside the web root, the
template-injection engine tests them for an expression the server evaluates,
the signature engine
sends the checks
described by signatures and records a finding for every match, and
[research](./scan-research.md) tests what looks promising beyond them. Scans run inside the
backend, stay inside the workspace's scope and report their progress live.
This guide covers starting a scan, its options and lifecycle, and the
signature library it draws from.

## Start a scan

Choose **New scan** in the sidebar, paste an address and start. A host
you have not added yet becomes a target by itself, and the scan stays on
that site. The same form opens from a target's page and the **Scans**
page; the API is
`POST /api/v1/scans`:

```json
{
  "target_id": 4,
  "url": "https://app.example.com/",
  "config": {
    "engines": ["crawler", "reflection", "headers", "injection", "signature", "research"],
    "crawl": { "depth": 3, "max_pages": 100 },
    "signatures": { "tags": ["sqli"], "severities": ["high", "critical"] },
    "http": { "concurrency": 10, "timeout": 15, "follow_redirects": false }
  }
}
```

Before anything is queued the backend checks that the target belongs to
the workspace and is not a wildcard, that the start URL is in the
scope when [scope](./workspace.md#scope-rules) is on, and that every engine exists. Every request an engine sends is
checked against the scope again, and upstream certificates are verified
under the same policy as the proxy.

| Option | Default | Meaning |
|---|---|---|
| `engines` | `crawler`, `reflection`, `headers`, `injection`, `redirect`, `traversal`, `ssti`, `signature` | The pipeline, in order (`GET /api/v1/engines` lists what is installed). Every installed scan engine runs by default. Add `research` for [research with a model](./scan-research.md) |
| `crawl.depth` | `3` (0 to 10) | Link depth from the start URL |
| `crawl.max_pages` | `100` (1 to 5000) | Pages the crawler visits at most; the usual locations `crawl.api_metadata` asks for are not counted |
| `crawl.browser` | `false` | Also open up to `crawl.browser_pages` pages (15) in a headless browser, for addresses that exist only once JavaScript has run. The pages may read, never change data. On in the new-scan form |
| `crawl.menus` | `true` | Also post the choices of a form that is only a menu, to read the pages it opens, see [Engines](#engines). **Open the pages of menus** in the new-scan form. On by default; turn it off where an extra POST could do harm |
| `crawl.api_metadata` | `true` | Also ask at the usual locations for an API description (`/openapi.json`, `/swagger.json`, `/v3/api-docs`) and for `/robots.txt` and `/sitemap.xml`, and follow the addresses they name |
| `crawl.historical` | `true` | Also start from the addresses the target's most recent finished [recon](recon.md) run found in a public web archive, reaching pages nothing on the live site still links to |
| `signatures.ids`, `tags`, `severities` | all active | Which signatures run; empty lists mean every active signature |
| `research.max_requests`, `max_minutes`, `max_tokens` | `200`, `45`, `1000000` | How far [research](./scan-research.md#limits) may go |
| `research.unattended` | `false` | Approve the research's data-changing test requests automatically, so a scan finishes with nobody watching ([Research](./scan-research.md#your-say-in-it)) |
| `access.enabled` | `true` | After the signatures, repeat the workspace's captured requests as your other accounts and signed out ([Access check](access-check.md)) |
| `http.concurrency` | `10` (1 to 200) | Parallel requests |
| `http.requests_per_second` | none (1 to 1000) | The most requests the scan sends in a second, over all its stages. A page opened in a browser counts once; what the page loads by itself is not spaced out |
| `http.timeout` | `15` s (1 to 300) | Per request |
| `http.follow_redirects` | `true` | Follow redirects. A hop must stay in scope and keep the port the scan started on (a default-port upgrade between 80 and 443 aside), so an open redirect cannot bounce the scan to another service on the host |
| `http.record_history` | `true` | Keep the requests the scan sends in the HTTP history, see below |
| `http.headers` | none | Extra headers on every request, for example an authorization header. A scan given a session this way (`Authorization` or `Cookie`) stops with the reason after 25 answers in a row of 401, 407, 419 or 440, instead of going on with a session that is no longer accepted, unless you give it a new one ([Change the session](#change-the-session-while-a-scan-runs)) |
| `http.session_profile_id` | none | Sign in as one of the workspace's [session accounts](session-profiles.md): every request carries the account's headers and the cookies of its jar that match the request, like a Repeater send; `http.headers` are added on top. If the site keeps refusing it (as above) the scan stops and the account is marked expired. **Sign in as** in the new-scan form. Not available for scans on an execution environment |

### Reflected input

The reflected-input engine is the scanner's own check for reflected
cross-site scripting; it needs no signature. It places a harmless marker in
each parameter the crawl found and reads the answer: a value that comes back
unescaped where a browser would run it is reported `high`, one that only
adds markup `medium`, and a value the application encodes is not reported.
It also marks identifier-like path segments (a number, UUID, hash or
letter-and-digit token, as in `/user/7`, not a plain route word), each
top-level field of a JSON request body seen in the proxy traffic
(captured or imported), each cookie the scan's own session currently
carries (the rest of the jar sent as it is, so only the cookie under
test changes), and request headers an application often echoes
(`Referer`, `User-Agent`, `X-Forwarded-For`, `X-Forwarded-Host`,
`Origin`). The marker carries angle brackets and quotes but nothing
that executes, so a hit proves the application failed to encode its
output.

### Security headers

The security-header engine is the scanner's own reading of what a response
declares about its own safety; it needs no signature and sends nothing to
provoke an answer. It fetches the target once and reports a missing
`Strict-Transport-Security` (over HTTPS), a missing `Content-Security-Policy`,
a response that is not pinned with `X-Content-Type-Options: nosniff`, a page
with no frame guard (clickjacking), and any cookie set without the `Secure`,
`HttpOnly` or `SameSite` flag. The cookie check covers not only the landing
page but every cookie the crawl saw on any response, so a session cookie set
only at login is checked too; each cookie name is reported once. These are
reported `low`, except a session cookie missing `Secure` or `HttpOnly`,
which is `medium`.

### Database injection

The database-injection engine is the scanner's own check for SQL injection;
it needs no signature. For each parameter the crawl found it sends the
parameter's normal value, then a value that closes a quote and a pair that
adds an always-true against an always-false condition. A database error the
normal value did not draw is reported as injection, and so is a page that
comes back as the original for the true condition and changes for the false
one. An identifier-like path segment (a number, UUID, hash or
letter-and-digit token, as in `/product/42`), a value a REST route often
puts straight into a query, is tested the same way, while a plain route word
is left alone. Each top-level field of a JSON request body seen in the proxy
traffic (captured or imported) is tested in its own request too, the other
fields left as observed, and so is each cookie the scan's own session
currently carries, the rest of the jar sent as it is, against the scan's base
address — so the engine reaches a JSON API and a session's own cookies, not
only query parameters and forms. The comparison removes the sent text and
long digit runs first, so a parameter that merely echoes its value, or a page
that changes on its own, is not mistaken for a hole. Nothing is read or
written from the database.

### NoSQL injection

The NoSQL-injection engine is the scanner's own check for a JSON request
body field reaching a MongoDB-style query; it needs no signature. For each
top-level field of a JSON body seen in the proxy traffic (captured or
imported) it sends the field's own value, then replaces it with a query
operator instead of data: `{"$ne": null}`, which almost any value the field
could hold answers true, against `{"$eq": <a value nothing has>}`, which
nothing answers true. A field that steers a filter answers the two
operators differently from each other and the first the same as the field's
own value — a login that accepts `{"$ne": null}` in place of a username
without ever checking the password it was given is the classic case. A
malformed `$regex` (an unbalanced parenthesis) is also sent on its own; a
database error it draws that the field's own value does not is reported the
same way a SQL error is. This covers only a JSON body's own field; a
query-string or form field tested as an operator needs an application's own
array/bracket convention, which is not covered yet.

### Open redirect

The open-redirect engine is the scanner's own check for a redirect a
parameter controls; it needs no signature. For each parameter the crawl
found it sends a canary address on an unrelated host, in a few forms (an
absolute URL, a scheme-relative `//host` and a backslash variant that some
filters miss), and reads the `Location` header the application returns. A
redirect whose location resolves to the canary host is reported: the
parameter steers the browser to a site the application never chose, which a
phishing or token-leak link abuses. The redirect is never followed, and only
the `Location` header counts, so a parameter that is merely echoed into the
page, or a redirect the application keeps on its own host, is not mistaken
for a hole.

### Path traversal

The path-traversal engine is the scanner's own check for a parameter that
reads a file path; it needs no signature. For each parameter the crawl found
it sends a value that climbs out of the served directory and names a file
every host has (`/etc/passwd`, a Windows `win.ini`), in a few forms
including an encoded and a nested variant that some filters miss, and reads
whether the answer carries that file's unmistakable content. A response that
discloses the file, which the parameter's benign value did not, is reported
as local file disclosure. The match rests on the file's own signature, so an
error page or a page that already holds it is not mistaken for a hole. The
files are only read, never written.

### Template injection

The template-injection engine is the scanner's own check for a parameter
rendered through a server-side template; it needs no signature. For each
parameter the crawl found it sends an arithmetic expression in the syntaxes
common engines use (`{{ }}`, `${ }`, `#{ }`, `<%= %>`), with the same
expression as plain text for a baseline, and reads whether the answer shows
the product the expression computes. A response that carries the evaluated
number, which the literal text did not, is reported: the server evaluated
the input, which often leads to remote code execution. The factors are
chosen so the product is not a number a page shows by chance, and the raw
response is read, so a client-side framework that would evaluate only in a
browser is not mistaken for the server doing it.

### Profiles

The new-scan form offers three starting points. A profile sets the
stages, signatures and crawl limits; for others of your own, change what
scans start from in **Settings › Scans**. The API takes the settings
themselves.

| Profile | What it does |
|---|---|
| **Full** | Crawl (depth 5, 500 pages), every active signature, research (up to 600 requests), access control |
| **Standard** | Crawl (depth 3, 100 pages), every active signature, access control |
| **Quick** | Crawl (depth 2, 25 pages), reflected-input check, critical and high signatures |

Only Full uses a [model](./scan-research.md); the other two never ask for
one. To only map a site, leave just the crawler on in **Settings › Scans**.
Headers for every request have their own field, **Extra headers**.

### Defaults

**Settings › Scans** sets what a new scan starts from: engines, signature
severities and tags, crawl depth and page limit, parallel requests,
timeout, redirects and recording in history. The new-scan form opens with
these values (with the engines of the scan being run again, for **Run
again…**), and a scan started through the API or by an agent without a
`config` uses them as saved. A scan that sends a `config` uses exactly
that. Session accounts and extra headers are chosen per scan and are never
part of the defaults. Only you can change them
(`GET` / `PUT /api/v1/scan-defaults`).

### Requests in history

With **Record requests in HTTP history** (`http.record_history`) on, every
request the scan sends and gets an answer for (in scope, admitted by the
engagement rules) is written to the workspace's history with source `scan`,
in batches while the scan runs, up to 5,000 per scan; the scan's summary
says how many (`recorded_requests`) and the log warns when the limit cut
the rest. Blocked and refused requests stay in the scan log only. In
history, `source:scan` shows them apart from browser traffic
(`source:browser`), workstation requests (`source:repeater`), saved
attack results (`source:intruder`) and imports. On by default; turn it off
under **More options** to keep a large scan out of your history.

## Watch it work

A scan that runs on this workstation has a **Live** tab (**Site** once it
has finished) that shows it at work:

- **What it is doing now** and why. During research this is the hypothesis
  being tested and the last step taken.
- **The site as it is found**, as a tree of folders and pages beside a map
  read from left to right: the site, its pages, the ideas of the research
  about each page, and how testing them went. A page shows the parameters
  it takes, an answer that was not a plain success, and on the map the
  number of its findings in the colour of the worst. Point at something
  to light its path, zoom with the wheel and drag to move around, or open
  the map in full screen or in its own window. Choosing a page narrows the
  request list to it, with its earlier requests from the history when the
  scan records them.
- **The requests** as they go out, newest first: the stage, the method and
  path, the answer, its size and how long it took, and for the research why
  it was sent. A recorded request opens in the history. The list holds
  still while you read it.

A scan keeps its site and its last requests after it finishes; one run on an
execution environment has no live view. This is served by
`GET /api/v1/scans/{scan_id}/traffic` and streamed as
`scan.traffic`; `GET /api/v1/scans/{scan_id}/traffic/page?place=shop.test/cart`
gives up to 150 requests for the selected page and its subpaths. New runs
remember which history entries belong to them. If history is off or full,
the scan keeps a redacted summary of the first request that established
each page. This summary contains no headers or bodies.

Older runs use the scan time window to find history entries when no other
run overlapped. If only the page summary remains, the view shows the
response count and HTTP status.

## Run history

The Scans page opens with the scan that is running, or else the latest
one: its stages, what it found by severity and the risk. The earlier runs
are below: where each started, what ran, what it found (the bar is
measured against the run that found most), when, and how long it took.
A run opens its own page (`/scans/{id}`). One line at the top says which
scan it is, how it stands and how long it took, with **Run again** and the
⋯ menu; while it works, its stages are under that line. Then its tabs:

- **Findings**: the list, worst first, beside the finding you are reading,
  which opens with its proof. The arrow keys walk the list. With more than
  three findings you can search it and narrow it to one severity, and a
  weakness found in several places is one heading that folds. At the foot
  of the list is what the scan left out.
- **Coverage**: what the scan did not test, why, and the step that closes
  each gap (choose an account, set a callback address, open the log), then
  its stages and the numbers behind them. The count on the tab is the
  number of gaps.
- **Site** (**Live** while it runs): see [Watch it work](#watch-it-work).
- **Research**: what it suspected, tested and [why](./scan-research.md).
- **Changes**: against an earlier scan.
- **Activity**: the live log.
- **Setup**: the settings it ran with.

On a narrow window a finding takes the place of the list, and **All
findings** goes back. A scan keeps listing what it found after a later scan
finds the same again.

### Coverage outcomes

The worker `status` records the execution lifecycle. Finished runs also
expose `result_summary.coverage` in the API and in **Coverage** on the scan
page. Outcomes include **Insufficient coverage**, **Authentication
required**, **Partially completed**, **Failed**, **Discovery only**,
**No findings**, and completed runs with findings. A run can record findings
and still have coverage limitations. **No findings** applies to the checks
that completed and the resources they reached.

The crawler summary counts addresses attempted and responses read.
`crawler.forms` counts observations, including repeats. Each record in
`crawler.form_inventory` keeps a method, same-origin action path and sorted
input names. Field values, action queries and fragments are excluded.
Repeated forms with the same names collapse into one record. Different
forms can share an action. The summary flags a partial inventory when it
reaches 1,000 records or 256,000 characters of paths and names.

`crawler.input_points` counts GET inputs plus distinct POST fields by
action path and name. `parameters` and `endpoints` retain their GET meaning.
Asset sync adds observed POST actions and their field names under POST.
Unless `crawl.menus` is on, discovery never submits a form, and it never adds an unrequested action to traffic.

Each HTTP scan starts its own cookie jar from the selected account or
configured Cookie header. Server updates and expiry apply on subsequent
requests, including redirects. They leave the saved account unchanged.

An explicit authentication
response or a same-origin redirect to an observed password page provides
evidence of an authentication boundary. An unverified session is reported
as a coverage limitation.

Local runs report observed HTTP exchanges by stage and status, including
requests that received no answer. The repeat count groups by method and
URL, excluding fragments. Requests with different headers or bodies can
share that key. After the tracker reaches its key limit the repeat count
is a lower bound. Browser subrequests and access-control replay have
separate capture paths, and remote workers may lack these local metrics.
The full-run counts are independent of HTTP history recording and the
retained request tail.

The signature summary distinguishes preparation skips, checks attempted,
checks completed successfully, execution skips, and errors. The activity
log provides details for individual entries. Older runs show an outcome
derived from the evidence their summaries retained.

## Compare, re-run and diagnostics

A scan keeps every issue its engines report, whether it is new or
already known (`result_summary.observed`, at most 2,000). When it has
finished:

- The **Changes** tab sets it against the previous finished scan of the
  same target, or another one you choose. It lists the issues new in this scan, those still present, and
  those no longer observed (fixed, or out of the scan's reach this time;
  retest before closing a finding). Each opens its finding when there is
  one. Scans from before this was kept compare by the findings they
  created (`GET /scans/{id}/compare?other_id=`).
- **Run again** (a scan from before `crawl.menus` existed also opens menus)
  queues the same scan again with the same start URL and
  settings. A scan that had extra headers asks first, with the old values
  filled in, because a token among them may have expired; an emptied one is
  left out. A scan that found a menu and left it closed asks too, with
  **Open the pages of the menu** on and a page limit that has room for them. Scope, the engagement rules and the emergency stop are
  checked again at that moment, so a re-run of a target that left scope
  is refused (`POST /scans/{id}/rerun`). In the row menu this is
  **Re-run with the same settings**, while **Run again…** there opens the new-scan dialog with the same target and
  engines, so you can change the settings.
- **Download diagnostics** (⋯) downloads one JSON document with the configuration,
  timings, summary (blocked hosts, TLS failures, counts), the observed
  issues and the stored log, for a bug report or an audit
  (`GET /scans/{id}/diagnostics`).

## Schedules

**Repeat every** in the ⋯ menu of a finished scan schedules the same
target, start URL and settings every 6, 12 or 24 hours, every 3 days or every week. Schedules
are listed above the run history. Every minute, Phantom starts the ones
that are due. Each run is created exactly like a new scan, so scope, the
engagement rules and the emergency stop are checked when the run starts.
A run is never authorised just because the schedule was.

- A refused run (for example, the target left scope) is recorded with
  the reason and tried again at the next interval.
- A run is skipped while the schedule's previous scan is still queued or
  running.
- Right click a schedule to run it now, pause or resume it, or delete it.
  Its scans stay when it is deleted.
- Setting up repeated testing is the user's decision: agents and
  requests with agent headers are refused (`GET|POST
  /scan-schedules`, `PATCH|DELETE
  /scan-schedules/{schedule_id}`, `POST /scan-schedules/{schedule_id}/run`).

## Retention

Finished scans are kept forever unless you choose otherwise. At the foot
of the scan history, **Kept forever** opens the choices: 30 days, 90
days or one year after a scan ended. The newest three scans of each
target always stay, so there is something to compare with. Queued,
running and paused scans are never removed. A removed scan's findings
stay and are detached from it, as when you delete a scan yourself. The
policy is applied when you change it and every six hours. Changing it
is for you only (`GET|PUT /scan-retention`).

## Engines

- **Crawler.** Same-origin discovery of links, parameters and forms.
  It also reads same-origin scripts, built bundles included, for what
  they name: the paths they call, a bundle's own chunks (followed and read
  too, so a lazily loaded part's own calls are found), and files they link.
  An address a script builds from pieces (`"/api/users/" + id`,
  `` `/api/users/${id}` ``) is one address with a variable in it. A call
  that changes data (POST, PUT, PATCH, DELETE) is written to the form
  inventory with its fields but never sent; a GET becomes an injection
  point like any other. So a single-page application's routes and API calls
  are found even when the page has no links. An OpenAPI or Swagger JSON document (linked, named
  in a script, or at `/openapi.json`, `/swagger.json` or `/v3/api-docs`
  while `crawl.api_metadata` is on) adds each GET operation's query
  parameters. With `crawl.api_metadata` on it reads `/robots.txt` and
  `/sitemap.xml` too: a path a `robots.txt` disallows is a hint about where
  the site keeps pages, so it is crawled like a link, and the sitemaps a
  `robots.txt` names, a sitemap index's nested sitemaps, and every address a
  `sitemap.xml` lists are read as well. Templated paths, other hosts and static assets are not
  followed, and apart from menus only GET requests are sent: other methods in an API
  description are never called. To crawl behind a sign-in, give the scan
  the session in `http.headers` (for example a `Cookie`), or sign in with
  a [session account](session-profiles.md). A scan given a session keeps
  it: it tells from the site's own answers which address ends the session
  (not from the word "logout", so one named in any language or as a number
  is caught) and leaves it alone. With a session account whose login recipe
  the scan can run, it signs back in and goes on; given only a `Cookie` it
  reads one page at a time to name the address, records it and skips it on
  the next scan of that target. An application that hides its pages behind a
  form or a script menu (a `<select>` of page names, say) gives a
  link-following crawler nothing to find. With `crawl.menus` on, the crawler
  posts the choices of such a menu and reads the pages they redirect to. A form
  counts as a menu when it has one list of four or more choices, a single
  button and no other visible field, and none of its names say it changes
  something (`delete`, `level`, `language`); three choices are tried first, and
  the rest only follow when one of them opens another page of the site. A form
  with a button in another alphabet is left alone. The words are English, so a
  button in another Latin-script language (`Supprimer`) is not recognised: turn
  it off where a wrong POST could do harm. A menu
  that was left alone is named in the scan's log. For other cases, browse it once through the proxy
  and the scan starts from those pages too, or add the `research` engine,
  which navigates like a person. With `crawl.historical` on, the crawler also
  starts from the addresses the target's most recent finished [recon](recon.md)
  run found in a public web archive: a page an old link, a removed feature or
  a past version left behind, which nothing on the live site links to
  anymore, but which may still answer. Discovered parameters become injection
  points: payload-driven signatures are also sent against the target's own
  inputs.
- **Signature engine.** Runs YAML signatures: requests, matchers,
  extractors, multi-step chains and payload attacks. Each match becomes a
  [finding](./findings.md) with its evidence. Writing signatures is
  covered in [Signature authoring](../reference/signatures/index.md).
- **Adaptive research.** A model forms hypotheses about this application
  and tests them; only what Phantom can repeat becomes a finding
  ([Scan research](./scan-research.md)).

New engines plug into a registry and declare what they consume and
produce.

## Lifecycle

Queued scans wait in one line and run in the order they were queued, as
many at a time as there are scan workers (`SCAN_CONCURRENCY`, 2 by
default). The waiting count is in Settings › Diagnostics and in the
`phantom_scan_waiting` metric.

A scan is `queued`, then `running` (and `paused` while you pause it), and
ends `completed`, `failed` or `cancelled`. Only the scan runner moves a scan between states, so the
stored status always matches what is happening. While a scan runs, the
interface shows its stages, progress and activity log from the
`scan.updated`, `scan.progress` and `scan.log` events. A scan can be
cancelled at any time. When the backend restarts, queued scans are queued
again and a scan that was running is failed with the reason. Deleting a scan keeps its findings.

**Pause** on a running scan stops it before its next request: a request
already sent finishes, nothing new leaves, and the scan keeps its worker
and its place. **Resume** carries on from there; **Cancel** ends it. A
pause lasts until Phantom stops: a scan still paused then is failed as
interrupted, like a running one. Scans that run on an execution
environment's worker cannot be paused.

### Change the session while a scan runs

**Change cookie** on a running or paused scan takes a new `Cookie`, header
lines such as `Authorization: …`, or a whole copied request. The scan uses
it from its next request and does not start over. Each header replaces the
one of the same name. A scan that signed in as a saved account goes on in
the session you gave instead; the account itself is not changed.

A scan given a session checks it while it works: after every page it
reads, and about every 30 seconds in the later stages. When the site has
signed it out, an account whose login recipe Phantom can run signs in again.
Otherwise the scan pauses, says why, and sends you a notification. Paste a
new cookie and it goes on from where it stopped, or renew the saved
account and press **Resume**. If the new session is not signed in either,
it says so and waits again. After 12 hours without an answer it fails with
the reason and keeps what it found. What it sent in the seconds before it
noticed went out signed out and is not repeated. A waiting scan holds one
of the scan workers. The check needs a page that looks different signed in
and signed out; without one only 25 refusals in a row (401 and the like)
are noticed.

Right click a scan in the history (or on a target's Scans tab, or
Shift+F10 on it) to open it, pause or resume it, cancel it while it is active, run it again with the
same engines, show its target, copy its link (`[[scan:id]]`), attach it to
the agent conversation, or delete it once finished (Del), confirmed in the
row.

## Signature library

The **Signatures** page lists the built-in signatures shipped in
`backend/templates/` and your own. Built-ins are read-only (duplicate one to
change it); your own can be written in the editor, validated by the
backend parser and enabled or disabled. Only the backend parses and validates signatures, so the
interface, REST and agents always agree on what is valid.

Right-click a signature in the catalogue (or Shift+F10) to open it,
duplicate it as a custom copy, enable or disable it, copy its id, or (for
your own) delete it after a confirmation in the row.

### What a scan leaves out

A large library asks a site for a great many addresses that are not
there. A scan saves those requests in two ways, and says how many in its
log.

- **An address that answered 404 is not asked for again.** The answer is
  remembered for its method and path, and given back to every later
  signature without a request; a payload list sends one request to an
  address first and stops there when it is missing. A page the crawler
  found, or one that has answered with anything else, is always asked.
- **Signatures of a product the site does not run are left out.** Before
  the signatures start, the scan looks for WordPress, Joomla, Drupal,
  Magento, PrestaShop, TYPO3, Moodle and OpenCart in the start page, its
  headers and cookies and the addresses the crawler found, and asks the
  product's own login address. Signatures tagged for a product it did not
  find are left out; all others run. `signatures.selection: "all"` in the
  scan's configuration runs every one, and so does a scan that names its
  signatures by id.

## REST and MCP

| Operation | REST | MCP tool |
|---|---|---|
| Engines | `GET /api/v1/engines` | |
| List, start | `GET`, `POST /api/v1/scans` | `scan_list`, `scan_start` |
| Read | `GET /api/v1/scans/{scan_id}` | `scan_get`, `scan_logs` |
| Pause, resume | `POST .../scans/{scan_id}/pause`, `.../resume` | `scan_pause`, `scan_resume` |
| Change the session | `PUT .../scans/{scan_id}/session` with `{headers}` | not available to agents |
| Cancel | `POST .../scans/{scan_id}/cancel` | `scan_cancel` |
| Delete | `DELETE .../scans/{scan_id}` | `scan_delete` |

Starting, pausing, resuming and cancelling scans needs the `testing` grant; reading them
needs `engagement` ([Agent permissions](../agents/permissions.md)). Headers
and logs returned to agents are redacted.
