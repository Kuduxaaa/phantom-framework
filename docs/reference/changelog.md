# Changelog

Phantom has no numbered releases yet: a workstation runs a commit of
`main`. This page records what changed for people running it, newest
work first within each area. Each update applies its database
migrations by itself; see the [release process](./releases.md).

## Unreleased (since `edfb9b9`, 28 November 2026)

### Slack and Linear

- **Ask Phantom in Slack and in Linear comments.** `@Phantom` in a channel you allow or `/phantom ask` for a private answer, and `@Phantom` in the comments of a team you allow. It only reads findings, targets and scans there, and is off until you connect it. See [Slack and Linear](../guides/integrations.md).
- **Create a Linear issue from a finding** after reviewing its draft. Questions in its comments are answered from that finding.

### Phantom AI

- **Phantom's assistant has the usual working tools.** It reads, writes, edits and searches files and runs commands in the sandbox, loads skills, calls your agents, asks you a question and waits for the answer, reads public pages, and searches the web once you set a search service. See [Working tools](../agents/model-providers.md#working-tools).

### Operation plans

- **Plan an engagement as a graph of objectives.** Prerequisites decide what can run next, proven results carry over as facts with evidence, and the plan shows its attack paths and what is still open. Over REST and MCP for now; there is no page yet. See [Operation plans](../guides/operation-plans.md).

### Reliability

- **A stopped or broken part no longer goes unnoticed.** A background job that dies is started again, an attack whose results cannot be stored pauses and says so, and the scan of a remote worker that went silent ends on its own.
- **Nothing is sent twice.** Sending a Repeater tab that is already sending, resuming a cancelled workflow, or using one approval in two calls at the same moment repeats no request.
- **HTTPS through the proxy no longer fills memory** when one side is slower than the other, a refused upload gets its answer at once, and an exchange that breaks off stays in the history with what arrived.
- **History and Access check open faster with large bodies**, and deleting many findings is no longer slow in a large workspace.
- **An exposed workstation lets agents in with their own token** when an access token is set; before, they were refused.
- **A malformed or cut request body ends its connection through the proxy.** What followed it could be relayed as a request of its own.
- **Backups include installed plugins**, and a damaged archive is refused with a reason.
- **The evidence of a finding is never pruned** by the history retention policy.
- **XPath extractors read XML that declares its encoding.** Before, they came back empty on it.

### Autopilot

- **A run can sign in and send your own headers.** `POST /autopilot-runs` and `autopilot_start` take a saved test account and extra request headers, as a scan does.
- **A run's goal can be redirected while it is still going.** Change it from the run's own page — **Change**, or **Set a goal** if it started without one — or with `POST /autopilot-runs/{id}/goal` and `autopilot_redirect`; the new text is told to the research as soon as it is reachable, the same best-effort way the one it started with was, and the eventual report's Limitations section carries the latest goal, not the one the run started with. Fixes a run never actually recording that it had told its research the goal at all, which the page now shows while it waits ("Telling the research…"). See [Autopilot](../guides/autopilot.md).
- **Autopilot proved false-positive resistance against a real lab server.** A lead that looked confirmed from its test alone is overruled by the independent check stage research always runs before trusting a result, so it never becomes a finding and the report says plainly that nothing was proven — proof, not one model's say-so, is what reaches a report (`test_autopilot_e2e.py::test_autopilot_overrules_a_refuted_lead_and_reports_nothing`). Together with the existing coverage test (a planted IDOR found and proven), the scope-refusal test and the shared model-pipeline's prompt-injection evaluation, this closes the M10 exit gate's practice-target evaluation.
- **Autopilot can wait for your approval instead of running fully on its own.** An **Approve test requests on its own** toggle, checked by default, chooses whether its research stage approves its own data-changing test requests or waits for a yes in the scan's Research tab instead, same as a hand-started scan; the run itself — scanning, verifying, reporting — always needs no attention either way. `unattended` on `POST /autopilot-runs` and `autopilot_start`, shown on the run's page and timeline. See [Autopilot](../guides/autopilot.md).
- **Autopilot runs a whole assessment from a goal.** Give it a target and, optionally, a goal ("Focus on auth and IDOR"), and it starts a scan with the research stage on and unattended, waits for it to finish, independently re-verifies every finding the way a human reviewer would before trusting it, and writes a pentest report from what it proved; what stayed unconfirmed is listed in the report's Limitations section instead of silently dropped. A run can be paused, resumed or stopped like a scan, stays inside the same scope and engagement gate, and is cancelled by the emergency stop along with everything else. REST `/autopilot-runs`, MCP tools (`autopilot_start`, `autopilot_list`, `autopilot_get`, `autopilot_pause`, `autopilot_resume`, `autopilot_stop`, `autopilot_delete`), and a new Autopilot page. See [Autopilot](../guides/autopilot.md).

### Agent

- **The agent can run nmap, dirb and other command-line tools.** Ask it to "run nmap against the target" or "use dirb here": it installs the tool in a container of its own, runs it and reads the output. nmap, dirb, gobuster, nikto, sqlmap, whatweb, wafw00f, curl and wget are available. Each run has one target, which must be in scope (or one of your targets while the scope is off), and asks for your approval like a scan; the emergency stop ends it. Needs Docker, and the new `docker` package from `backend/requirements.txt`; with Docker Compose it is [a separate choice](../guides/agent-sandbox.md#docker-compose).
- **A reply that cites nothing no longer carries a warning.** The amber line "No evidence cited" above longer replies is gone; the evidence line still marks cited objects as found or not found.
- **A masked credential stays with the host it was captured for.** An agent that cannot read captured secrets can still resend a request that carries them, but no longer to a host of its choosing: a replay, a held message or a Repeater draft that keeps a stored credential is refused when the agent points it at another host (`permission_denied`, reason `credentials_bound_to_host`). The agent replaces the masked values with its own, or keeps the host.
- **While the scope is off, an agent sends only to your targets.** Before, an agent could send a request to any host as long as the scope was off, which is how a new installation starts; the rule existed only in its instructions. Now such a request, and an agent adding a target, waits for you in Settings › Privacy › Agent approvals like a scan does; approving adds the host as a target. Your own requests are unchanged, and **Let agents start** still lets agents go on without asking.
- **An agent can no longer overstate broken access control.** Such a finding is saved as tentative unless a linked request was answered to two different accounts, and the agent is told what would prove it.
- **A finding the agent records now carries a CVSS vector, so its severity is backed by a score** rather than a bare label. The agent sets the vector and the severity follows it, so the finding's rating and its CVSS panel agree and a reviewer sees the reasoning behind the number.
- **For a cross-user access check, the agent asks you to add the identities** in Proxy › Access check instead of trying to create them itself. Saved accounts hold their own credentials, which stay hidden from the agent, so adding them is yours to do; the agent runs the check once they exist.
- **The model chip shows where the model runs.** A small chip (a processor) or globe next to the model's name says whether it answers on this machine or over the network, so a model whose own name ends in "(web)" is not mistaken for one your prompts leave the machine to reach. The same local-or-remote line was already in the picker and the hover.
- **The Team page is gone.** Goals belong in a conversation, where you call an agent with `@` ([Your agents](../agents/team.md)). Researcher and Verifier stay; Coordinator and Reporter, which only worked on that page, go unless you changed them, and an agent of yours with one of those roles becomes a researcher that only reads. Updating deletes past team runs with their claims and reports; their conversations move to the archive, and recorded findings stay. `/api/v1/team/runs` no longer exists.
- The message field has more room: whether the agent runs without asking is an amber shield instead of a wide chip (hover for the words, click to be asked again), and the model's name takes less width. A model Phantom runs is called Phantom in the conversation, not by the name of its connection.
- When the agent confirms a vulnerability and is allowed to record findings, it now saves it with its proof and links the requests that show it, so what it proves joins the findings and reports instead of staying in the conversation.

### Proxy

- **Collections can import a GraphQL introspection result.** **Import GraphQL…** on the Collections tool turns the standard introspection query's JSON response into a new collection: one request definition per query or mutation root field, each a `POST` to the endpoint given, with the smallest selection its return type needs and a typed placeholder for every required argument; a field whose return type never reaches a plain value is left out rather than sent as a query that would not validate, and subscriptions are left out entirely. REST `POST /collections/import-graphql`, MCP `collection_import_graphql`. See [Request collections](../guides/collections.md#import-a-graphql-introspection-result).
- **Collections can import a Postman collection.** **Import Postman…** on the Collections tool turns a v2.x collection export into a new collection: one request definition per request item, folders read recursively and named by their folder path, a `{{name}}` resolved from the collection's own top-level variables — nothing is sent. REST `POST /collections/import-postman`, MCP `collection_import_postman`. See [Request collections](../guides/collections.md#import-a-postman-collection).
- **Collections can import an OpenAPI or Swagger description.** **Import OpenAPI…** on the Collections tool turns a JSON or YAML description, 3.x or 2.0, into a new collection: one request definition per operation, a query or header parameter as an empty value to fill in, and a `{}` body placeholder where an operation declares one — nothing is sent. REST `POST /collections/import-openapi`, MCP `collection_import_openapi`. See [Request collections](../guides/collections.md#import-an-openapi-or-swagger-description).
- **A credential quoted in the middle of a sentence is masked.** A header such as `Authorization: Bearer …`, `X-Api-Key: …` or `Cookie: …` was masked only when it started its line, so one quoted in a note, a finding or a `curl` command left in the clear in an export or an agent's result. It is now masked anywhere in a line when its value looks like a credential, and so is a bare `Bearer …` or `Basic …`; ordinary text such as "Bearer authentication is missing" stays as it is. The interface matches. See [Redaction](../agents/mcp.md#redaction).
- **A numeric secret under a sensitive key is masked in unparsed text too.** A one-time code or similar number under a key like `otp` or `token` was masked when the JSON parsed, but not when it was scanned as plain text — a truncated capture, or JSON sitting inside a larger body or a raw message. The text scan now masks it there as well, and still leaves booleans and `null`, which carry no secret. The interface matches.
- **A credential posted as `multipart/form-data` is now masked.** When a password or a client secret is sent as a form-data part, its value sits on its own lines after the part headers, where the field scanners never looked — only the part name did — so the secret went out in the clear in an export or an MCP payload. The body of a part whose field name is sensitive is now masked, with the boundary read from the body itself; other parts, including uploaded files, are left untouched. The masking in the interface matches.
- **Secret masking now reads a credential field however its name is cased.** A JSON field, query parameter or form field named `accessToken`, `refreshToken`, `clientSecret`, `userPassword`, `apiKey` or the like had its value shown in full, because only the exact lower-case spelling (`access_token`, `client_secret`, …) counted as sensitive — the camelCase forms that OAuth and most JSON APIs use did not. A name is now read in a canonical spelling, so the credential word is seen whatever case style or prefix it carries, while broad, usually-innocent names such as `zip_code` or `primaryKey` are still left alone. The masking in the interface matches.
- `Access-Control-Allow-Credentials` and the other cross-origin policy headers are shown as they are instead of being masked like a secret.
- **Any browser session can become a test account.** **Save sign-in** is now beside every session on the Browser page, and Access check offers your open sessions when you add an account, so nothing has to be pasted. A sign-in kept as a token rather than a cookie is saved as well.
- **The research browser's address bar follows you.** Clicking a link or sending a form inside the page now updates the address; before, it kept showing the last one you had typed.
- **Emoji, dictation and input methods type into the page of the research browser.** Such text used to end up in Phantom's address bar.
- **A notice keeps its shape while it closes** instead of collapsing to one letter per line.
- **A second scan no longer reports public pages as leaked personal data.** The access check read back its own earlier requests as if they were yours, so a public page showing an email address could be recorded as served without signing in. It now ignores what it sent, and an address printed on a sign-in form is not treated as someone's data.
- **A scan's access check looks at real pages, not at the scanner's own misses.** It used to resend every probe that had answered "not found" as each saved account, which took minutes and filled the matrix with rows that could not be compared. Requests answered with such an error are now left out, here and when you start a check yourself.
- **Access check no longer misses a leak behind an earlier failed capture.** When a page was first captured with an error or an expired session, the check now uses the capture that was answered, and judges how much the data matters from the owner's current answer. A row that still cannot be compared says why.
- **The research browser's address bar selects the address when you click it**, so what you type replaces it instead of being added to the end.
- **Intercept turns off where you turned it on.** While it waits for traffic, the pause symbol and the button beneath it switch it off; before, only the toolbar did.
- **Access check lets you keep more than one account.** The add-account form used to appear only while no account was saved, so a cross-user authorization matrix — the point of the check — could never be built. An "Add account" control now stays with the account list, so you can add a second and third identity and compare what each one reaches.
- **Repeater flags an out-of-scope address before you send.** When the scope is
  on and you point a tab at an address outside it, the "Send to" popover says so
  under the field — the same scope the engine enforces, so a refused send no
  longer comes as a surprise. The send itself is left to you: Repeater is a
  manual tool, and the backend still refuses an out-of-scope one.
- **Repeater sends over HTTP/2.** The version beside the address switches between HTTP/1.1 and HTTP/2, and a request captured over HTTP/2 opens that way. The response shows the version it came with, trailers included, and a server that does not speak HTTP/2 is named as the reason. An Intruder template whose first line ends in `HTTP/2` goes out the same way.
- Repeater shows a tab the agent or another window opens while it stood empty, instead of keeping the "Nothing to repeat" message beside tabs that already exist.

### Scans

- **A research test is told what the scan knows about its own address.** Its lists used to be cut from the front, so finds about the address could be missing while unrelated ones were shown, and a list cut to nothing said "none". Now the nearest come first and every list says what it leaves out.
- **Research knows how far each finding is shown, and what earlier scans of the target settled.** A finding is told as proven, validated, detected, a lead, dismissed or marked fixed, instead of all being "already confirmed". The first look also gets what earlier research confirmed, ruled out or left open, with its date.
- **A research proof joins the finding a check already made** for the same weakness in the same parameter, when that finding has no proof yet. The second look may lower a severity, and no model raises one.
- **The Research tab shows who sent each request of a proof, and how many requests the second look sent itself.** A `401` to an account that should be signed in no longer rules a claim out.
- **A research finding is called proven only when two independent looks agree.** If they disagree it is kept as tentative, with the reason. Phantom also tests a few ordinary explanations with requests of its own after a proof holds; for a `POST` the approval lists them.
- **A leaked secret that Phantom masks is no longer taken for one the application protects.** Answers tell the model how many values Phantom hid.
- **Research no longer fails when no callback address is set.** The model was offered a function that could not work, and using it ended the whole stage.
- **An answer to a research question is no longer lost** when it comes just as the research would end.
- **You can point a scan's research at an objective.** Name what the research should look for — an access boundary, a class of bug, an area of the site — under **More options** (or `config.research.objective`), and it hunts toward that instead of casting about: the objective steers which hypotheses it forms and which leads it follows, while a clearly serious issue outside it is still worth a note. A directed scan also keeps looking for new leads over more rounds than an open-ended one, which stops sooner to avoid wandering — both inside the same request, time and token limits. It never reaches the independent proof check, so what confirms a finding stays its own question, and it is kept in the scan's research summary. An empty objective leaves an open-ended scan unchanged.
- **A follow-up hypothesis carries the evidence of the one it came from.** When the research opens a hypothesis off an earlier one, it is now given the requests that earlier verdict rested on, with a note that it can read them — so it builds on what was already shown instead of re-deriving the groundwork, and a multi-step finding comes together with its evidence intact.
- **A new NoSQL-injection engine checks each JSON request body field against a MongoDB-style query, needing no signature.** It replaces the field's own value with a query operator instead of data — `{"$ne": null}`, true for almost any value the field could hold, against `{"$eq": a value nothing has}` — and reports a field that answers the two differently and the first the same as its own value, the classic hole behind a login that accepts "not equal to nothing" in place of a username without ever checking the password it was given. A malformed `$regex` is also tried on its own, for a database error the field's own value does not draw. This covers a JSON body's own field; a query-string or form field tested the same way needs an application's own array/bracket parameter convention, not covered yet.
- **The reflected-input and database-injection engines now test a JSON request body field and a session cookie, not only query parameters, form fields and path segments.** The reflected-XSS check places its marker in each top-level field of a JSON request body seen in traffic, and in each cookie the scan's own session currently carries, the rest of the jar left as the session has it; the SQL-injection check (error-based and the boolean true/false reading) now does the same for cookies, having already covered JSON bodies. A cookie test is sent to the scan's base address with only the cookie under test changed, so a session cookie that reaches a query or an application's own output is caught the same way a query parameter already was.
- **Recon now checks jQuery and Bootstrap against OSV.dev's own advisories, by the exact version the page shows.** Both are published to npm under the same code recon already reads a version for from a script path or a class name, so a detected version is asked about there and a known advisory becomes a suspected lead — a version match, not proof the page reaches the weak code, the same tentative finding a vulnerable dependency's own lock file entry already gives. nginx, Apache, WordPress and the rest of what recon fingerprints are not matched yet; that needs a vendor/product/version-range lookup, which waits on INTEL's unified data model.
- **Angular joins jQuery and Bootstrap in that same OSV.dev check.** An Angular app's root element carries its own exact framework version in an `ng-version` mark, which recon already read; that version is now also asked about on OSV.dev under `@angular/core`, the npm package Angular's own advisories are filed against, a mark checked live against a real advisory before adding it.
- **Recon now flags a port that answers as a service which should rarely be reachable from outside at all**: Redis, MongoDB, the Docker API, Memcached, Elasticsearch, etcd, a kubelet, CouchDB, ZooKeeper, VNC or Telnet. Most of these ship with no authentication by default, so the open port alone — before any credential is tried — is reported as a suspected lead.
- **Recon's subdomain takeover check now recognises 10 more services**: Heroku, Shopify, Tumblr, Fastly, Zendesk, UserVoice, Webflow, Statuspage, Unbounce and Campaign Monitor, each by the exact text its page shows for a name nobody claims, the same *suspected* lead the original set already gave for GitHub Pages, S3 and the rest.
- **Recon now catches a TLS service that still accepts a cipher with no encryption or no authentication.** An anonymous or NULL cipher suite completes a handshake that looks secure — the padlock shows — while leaving traffic readable, or leaving either side unable to tell who it is really talking to. Recon tries one on its own, apart from the service's normal cipher list, and flags it by name if the service accepts it. RC4 and (3)DES are not tried: gone from most current OpenSSL builds, so a check for them would read "not accepted" on every service, telling you nothing about the service itself.
- **Recon now catches an SPF record that spends too many DNS lookups.** `include`, `a`, `mx`, `ptr`, `exists` and the `redirect` modifier each cost one DNS lookup to evaluate (RFC 7208); past 10, most mail servers treat the record as broken and give up checking it, silently losing the spoofing protection a fine-looking record promised. Recon now follows a record's `include` and `redirect` chain and reports the total, flagging it past the limit.
- **The crawler starts also from the addresses a public web archive remembers.** With `crawl.historical` on (the default), a scan on a host with a finished [recon](../guides/recon.md) run also crawls the addresses that run's archive step found — an old link, a removed feature, a past version — reaching pages nothing on the live site still links to. See [Scans](../guides/scans.md#engines).
- **The crawler reads `robots.txt` and `sitemap.xml` for addresses.** A path a `robots.txt` disallows is a hint about where a site keeps pages — often the interesting ones — so the crawler now follows it like a link; the sitemaps a `robots.txt` points to, a sitemap index's nested sitemaps, and every address listed in a `sitemap.xml` are read as well. On OWASP Juice Shop this reaches the `/ftp` directory of leaked files that nothing linked to. This is part of `crawl.api_metadata` (on by default), beside the OpenAPI probing. These guessed addresses do not use up the page limit, so a scan with a small `crawl.max_pages` still reaches the pages the site links to.
- **A valid token or cookie session is verified from the site's API, not only its front pages.** On a single-page application whose client routes all serve the same shell, the scan used to compare those look-alike pages, decide it could not tell a signed-in visitor from a stranger, and report the session "unverified" even when the token worked. It now puts the API endpoints the crawl reached — the ones that answer by who is asking — first when checking, and keeps a reserve so this curated check still runs after the live during-crawl checks have looked at the shell pages. An authenticated scan whose session is confirmed also no longer reports "authentication required" just because a few addresses that account cannot reach answered 401.
- **The scanner's own SQL-injection check now recognises a Node/SQLite error.** An error-based finding rested on a set of database error signatures that did not include the `SQLITE_ERROR: … syntax error` shape that Sequelize and better-sqlite3 (behind many Node apps, OWASP Juice Shop among them) return, so a quote that broke such a query was seen but not reported. That form is now recognised.
- **A payload behind an empty comment is no longer missed in Docker.** A browser closes `<!-->` at once, but Python 3.12, which the Docker image runs, read on to the next `-->` and skipped the markup in between, so the polyglot XSS signature found nothing there.
- **The source-code scan follows a few more request flows and drops some false alarms.** In Python code, a request value compared to another request value is still followed to the sink (the comparison proves nothing about it), a value carried through a dictionary comprehension is now followed, and a value compared to a fixed string written the other way round (`"id" == q`) is no longer wrongly reported. In PHP code, `str_replace`, `str_ireplace`, `substr_replace` and `strtr` now carry the request value through, so a flow that passes through one of them is no longer missed. In Java code, `String.valueOf(x)` now carries the value through (it was read as a converter like `Integer.valueOf`), a `StringBuilder` named `out` or `resp` is no longer mistaken for the response, and a request value that only fills the path of a fixed-host URL is no longer reported as server-side request forgery. In JavaScript, the string form of `setTimeout`/`setInterval` is now treated as a code-execution sink like `eval` (a function argument is left alone).
- **A scan that is signed out waits for you instead of failing, and its cookie can be changed while it runs.** Paste a new cookie on the scan's page and it goes on from the same place ([Scans](../guides/scans.md#change-the-session-while-a-scan-runs)).
- **The scanner now finds server-side request forgery on its own (CWE-918).** A new SSRF check tests each address-like parameter the crawl found two ways: it points the parameter at a cloud instance's metadata service and reports it when the answer carries a field only that service returns, and — once you set a callback address (Proxy › Callbacks) — it points the parameter at a one-time callback and reports it when a request reaches the callback, which catches a blind SSRF that shows nothing in the page. The check runs in the built-in defaults, after the XXE check.
- **The command-injection and XXE checks now catch the blind cases, where the application shows nothing.** Command injection adds a time-based reading (a value that asks the shell to wait) and, with a callback address set, an out-of-band one (a value that asks the shell to fetch a one-time callback). XXE adds an out-of-band reading: an external entity pointing at a one-time callback the parser fetches, which proves the vulnerability when nothing is reflected. Each delay is confirmed against a control request so a page that is merely slow is not reported.
- **The scanner now finds command injection, PHP code injection and XPath injection on its own, and checks XML endpoints for XXE** — four native checks that need no signature, each proven by how the application answers. For command injection it asks the shell, after a separator, to echo a marker spelled so only a shell collapses it to its plain form, so a reflection of the value can't be mistaken for a hit (CWE-78). For PHP code injection it sends an arithmetic expression written as PHP and watches for the computed result a neutral baseline never shows (CWE-94). For XPath injection it reads an XPath error a balanced value doesn't draw, or an always-true against an always-false condition (CWE-643). For XXE it resends an XML request with an internal entity carrying a marker, and reports it only when the marker comes back expanded — a benign check that reads nothing from the host (CWE-611); the crawler now finds the XML-body request itself from a page's own script (an `XMLHttpRequest` or a `fetch` that posts XML), so the check runs without the request first passing through the proxy. The four run in the built-in defaults, after the template-injection check.
- **A form is now submitted with every field filled.** The scan sends each of a form's other fields the way the page would — a submit button with its own value, the rest with a filler — so a page that refuses an incomplete form ("please enter both fields") is tested instead of skipped. Before, the other fields were left empty, so a reflected or injectable field on such a form was missed.
- **Endpoints named only in a page's own script are found.** The crawler now reads a page's inline `<script>`, not only its separate `.js` files, so an address it fetches there (an AJAX call) is crawled and its parameters tested. A path that only appears inside a markup string is left alone, so this adds real calls without chasing text.
- **A reflected request header is checked on every page the crawl reached, not only the page the scan starts from.** A header such as `Referer` or `User-Agent` is handled by whichever page echoes it, so the reflected-input check now places its marker on a sample of the crawled pages.
- **The scanner now finds blind SQL injection on its own, by time.** When a parameter reaches a database but shows no error and no true/false page difference — the blind case the error and inference checks could not reach — the engine sends a payload that tells the database to sleep (MySQL `SLEEP`, PostgreSQL `pg_sleep`, SQL Server `WAITFOR`, in string, numeric and bracketed context) and measures how long the answer takes. A delay that follows the sleeping payload but not an identical zero-delay control, and holds on a second look, is reported as time-based blind SQL injection; the delay fires only on a real injection, so a parameter that is not injectable costs a few quick extra requests. A uniformly slow site, where the control is just as slow, and a single jittery answer are both left unreported.
- **The scanner now finds blind SQL injection on its own, by time.** When a parameter reaches a database but shows no error and no true/false page difference — the blind case the error and inference checks could not reach — the engine sends a payload that tells the database to sleep (MySQL `SLEEP`, PostgreSQL `pg_sleep`, SQL Server `WAITFOR`, in both string and numeric context) and measures how long the answer takes. A delay that follows the sleeping payload but not an identical zero-delay control, and holds on a second look, is reported as time-based blind SQL injection; the delay fires only on a real injection, so a parameter that is not injectable costs one quick extra request. A uniformly slow site, where the control is just as slow, and a single jittery answer are both left unreported.
- **A reflected cross-site CORS origin is now noticed in recorded traffic.** The passive check reported only the `null` origin with credentials; it now also reports a response that echoes the request's own cross-site `Origin` back in `Access-Control-Allow-Origin` while allowing credentials, which lets another site read the answers as the signed-in user. Reflecting the site's own origin, or allowing a cross-site origin without credentials, stays quiet.
- **A malformed signature no longer stops the others.** A size matcher written as a single number rather than a list is now read the same way a status matcher already was, instead of raising and ending the run for that signature; and an error while evaluating a DSL clause is contained to that clause, leaving a cancelled scan free to stop.
- **Open redirect is also caught when the page redirects from its body.** The check read only the `Location` header. A page that sends the browser on with a `<meta http-equiv="refresh">` or a script that sets `location` is now caught too, reported at a lower confidence because the browser has to run the page. The canary host is anchored to a real redirect sink, so a value merely echoed into the page, or placed in a link the user would have to click, is not reported.
- **Template injection now covers Velocity and is confirmed by a second request.** The template-injection check adds a Velocity `#set` expression, which the `${ }` syntaxes do not reach, so a Velocity target is caught. And the evaluated product is now re-sent and kept only if it shows again, so a page that happened to carry the number once is not reported.
- **Reflected XSS is caught when a filter encodes only one of quotes or angle brackets.** The reflection marker carries both `<…>` and quotes, and a hit needed the whole marker to come back raw. An application that escaped the angle brackets but left the quotes — enough for a value to break out of an attribute — or that escaped the quotes but left the angle brackets, which still forms a tag, was missed. Each part is now read on its own by the same context rules, so a one-sided filter no longer hides the hole, while a quote that merely lands in page text is still not reported.
- **An error-based SQL injection finding is now confirmed by a second request.** A true/false reading was already re-checked before it was reported; a database-error reading was not, so a page that errored once on its own could be blamed. The error reading is now re-sent and kept only if it holds, as the true/false reading is. A real injection errors every time, so nothing genuine is lost.
- **Path-traversal testing covers more encodings.** The scanner now also sends a double-URL-encoded climb, a null-byte variant, and an absolute path on both Unix and Windows, alongside the existing forms, so a server that decodes twice or trusts an absolute path is caught. A finding is still raised only when the answer carries the real file's signature, never on an echo, so the wider set adds reach without noise.
- **An ineffective `X-Frame-Options` is now called out.** Clickjacking was flagged only when the header was absent; a value that no current browser honours — `ALLOWALL`, or the deprecated `ALLOW-FROM` — was treated as protection. The page is now reported unless the header is exactly `DENY` or `SAMEORIGIN`, or a `frame-ancestors` policy guards it.
- **The Java response-writer check now reads every argument.** A `format`/`printf` into the response (`response.getWriter().format("%s %s", a, b)`) or a `write(content, offset, length)` only had its last argument checked, so request data in an earlier argument was missed. Every argument written to the response is now followed, and each `+` concatenation in it is still weighed piece by piece so an escaped part is not counted.
- **A JavaScript file with a nested-brace template literal is no longer skipped.** A template literal whose `${...}` held two or more levels of braces — a `JSON.stringify` of a nested object, a styled-components or GraphQL tag, any nested object or call argument — made the tokenizer give up on the whole file, so every finding in it was missed. The tokenizer now balances braces inside a hole however deeply they nest, and the file is scanned as usual.
- **A URL encoder no longer hides an injection into a quoted expression (JavaScript).** `encodeURIComponent` and `encodeUri` leave `'`, `(`, `)` and `*` untouched, so a value passed through one and then dropped into an XPath query, a template, `eval` or a SQL string is still injectable. The JavaScript source scan now follows the value on through the encoder for those sinks and reports it, while still treating the encoder as a valid escape inside a URL.
- **The source scan now finds XPath injection.** When request data reaches an XPath query — an `.xpath()` call in Python (`lxml`, Scrapy, parsel), `SimpleXMLElement::xpath` in PHP, or `document.evaluate` and the `xpath` package's `select` in JavaScript — it is reported as XPath injection (CWE-643), since a query built from input can read nodes the user should not see or bypass a check. The sink names are distinctive, so a fixed query, a no-argument call, or an `evaluate`/`select` on an unrelated object is left alone.
- **The source scan now finds LDAP injection.** When request data reaches an LDAP search filter — PHP `ldap_search`, `ldap_list` or `ldap_read`, or Python's `python-ldap` `search_s`, `search_ext_s` or `search_st` — it is reported as LDAP injection (CWE-90), since a filter built from input can widen the query or bypass authentication. Only the filter argument is followed (a fixed filter with an unrelated tainted argument is left alone), and the distinctive function and `_s` method names keep it clear of ordinary `search` calls.
- **The JavaScript source scan now finds XML external-entity injection (XXE).** When request data reaches a `libxmljs` parse — `parseXml` or `parseXmlString` — whose options turn on entity resolution with `noent` or `replaceEntities`, it is reported as external-entity injection (CWE-611). libxmljs keeps entity resolution off by default, so the flag is the signal: a plain parse, one with the flag set to `false` or `0`, or a fixed XML string is left alone. This completes XXE coverage across all four source languages (PHP, Python, Java, JavaScript).
- **The Java source scan now finds XML external-entity injection (XXE).** When request data reaches an XML parser that resolves entities — a `DocumentBuilder`, `SAXParser`, `SAXReader`, `SAXBuilder` or JAXB `Unmarshaller`, through `parse`, `read`, `build` or `unmarshal` — it is reported as external-entity injection (CWE-611), because those parsers load DTDs and resolve entities unless hardened. The parser is recognised by its type, whether it is used inline (`new SAXReader().read(x)`) or through a variable (`DocumentBuilder db = …; db.parse(x)`), so a `parse` or `read` on anything that is not an XML parser is left alone, and a fixed or untainted source is not reported. This is the same dangerous-by-default model the scan already applies to Java deserialisers.
- **The Java source scan now finds FreeMarker template injection.** When request data reaches a `new Template(name, source, config)` as the template source — directly, or wrapped in a `StringReader`, `BufferedReader` and other carrier readers — it is reported as template injection (CWE-1336), since FreeMarker compiles and runs the template text. A fixed template, a call where no request reaches the source, and a one-argument `new Template(...)` that is not the FreeMarker shape are not reported. As part of this, request data carried through a wrapping reader or stream (`new StringReader(value)`) now stays followed into any sink, not only outgoing-request constructors.
- **The Python source scan now finds XML external-entity injection (XXE).** When request data reaches an `lxml` parser — `etree` or `objectify` `fromstring`, `XML`, `fromstringlist` or `parse` — it is reported as external-entity injection (CWE-611), because `lxml`'s parser resolves entities and loads DTDs by default, so attacker XML can read local files and expand entities. The safe stdlib `xml.etree` parser carries the same function names, so the scan tells them apart by the import and reports only the `lxml` one; a value parsed from a constant, or where no request reaches the parser, is not reported. This matches the existing PHP XXE detection.
- **A client route read from a built bundle is no longer mistaken for a state-changing call.** When the crawler read an address written as a bare string — a single-page route or an API-path constant, not an argument inside a `fetch`/`axios` call — it scanned ahead for the request method and body and could pick up the `method: "POST"` (or `PUT`/`DELETE`) and fields of a *different* statement nearby, as far as 800 characters on. An address marked state-changing is recorded but never requested, so the route was silently dropped from active testing: a reachable endpoint left unscanned. The forward read now stops at the semicolon that ends the address's own statement, which a call's arguments never contain, so a bare route keeps no borrowed method and stays in the scan, while a real `fetch`/`axios` call — single-line or multi-line — still has its method and fields read.
- **An access check no longer calls two accounts' data the same when a telling field differs.** When a JSON response shared most of its fields across accounts — the same settings, labels and enums — but a telling field like a balance or an account number differed, the check could read the two as the same data and report a broken-access-control exposure that was not there: each account was seeing its own record. The JSON comparison now requires the telling fields themselves to agree before calling it the owner's data, the same rule the page comparison already used, so a differing balance or ID reads as proper isolation. A genuine exposure — the owner's values coming back to another account — still reads as the owner's data. The comparison also fails closed instead of erroring when a response body is missing.
- **The proof excerpt on a signature finding no longer runs across line breaks.** The snippet that shows which text a regex matcher recognised matched its pattern's `.` across newlines, so on a multi-line body it could splice together far-apart lines into one misleading span. It now matches per line, like the matcher that decided the finding, so the evidence shows the text that was actually recognised.
- **A signature's extractors now pull the value the author meant.** A regex extractor's `.` no longer crosses line breaks, so `token=(.*)` captures one line's value instead of running on to the next; a pattern with no capture group now returns the whole match rather than nothing; a header extractor matches `content_type` to a `Content-Type` header the way the rest of the engine already does; an empty captured group is kept instead of dropped; and a malformed `group` value no longer aborts the other extractors. These values feed the next request in a chained signature, so the wrong one quietly broke the chain.
- **A signature written with a common YAML slip no longer loads as a silent do-nothing.** When a single matcher or the request block was written as a mapping without the list dash, Phantom used to read it as its keys, drop it, and still accept the signature — so it ran and found nothing while looking healthy. The one item is now recovered into a list, a signature with nothing to send or match is rejected with a reason, the `size`/`binary` matchers and the `kval` extractor now check for their field like the others, and a status or word written as a bare number or string is normalised to the list the matcher expects.
- **Signature matching no longer misfires on a few malformed or ambiguous clauses.** A DSL matcher that compares an un-extracted or misspelled variable with `!=` used to be true against every response, reporting a finding that was not there; it now fails closed unless the variable resolves. A `binary` matcher with a non-hex pattern, and a `status` matcher written as a single number rather than a list, used to raise and abort the whole signature run; both now behave. And a `regex` matcher's `.` no longer crosses line breaks by default, so a pattern like `<title>.*</title>` stops swallowing everything between two far-apart tags — matching how these signatures are written elsewhere.
- **The open-redirect check now catches the backslash form a browser follows off-site.** A `Location: /\evil.example/` keeps a redirect on-site for a naive URL parser but sends a real browser to `evil.example`. Phantom normalises the backslashes the way a browser does before reading the target, so this redirect — a payload the scanner already sends — is no longer reported safe.
- **A Windows file disclosure recognised only by the `win.ini` 16-bit marker is now labelled Windows, not Unix.** The path-traversal finding still fired, but the operating system on it could be wrong; each file signature now carries its own platform.
- **A CVE whose applicability is written by exclusion is no longer reported against a version it spares.** NVD can mark a configuration node as negated — a match there means the version is *not* affected. Phantom read such a node as an ordinary match; it now skips negated nodes, so those CVEs stop appearing as false positives.
- **Release builds that carry a word or a date are matched to their version.** A Spring `.RELEASE`/`.Final`/`.GA`, a Jetty `.v20210927`, and semver `+build` metadata now compare equal to the bare version, and a Maven `-SNAPSHOT` sorts just before it — so a CVE named against the plain version still matches the build seen on a target.
- **A SARIF result's level follows its severity regardless of letter case.** A finding whose severity arrived capitalised (for example from an imported report) no longer falls back to `note`; `Critical` and `HIGH` map to `error` as they should.
- **SARIF export carries `security-severity`, so CI tools rank the alerts.** Each rule now states a CVSS-like score — the finding's real CVSS where it has one, otherwise a score that matches its severity band — under the property GitHub code scanning and similar readers use to sort and threshold alerts. Phantom already read this on import; now it writes it too.
- **Pre-release versions are ordered correctly when matching CVEs.** A dev build now sorts before an alpha, then beta, then a release candidate, then the release — so `2.0.0-alpha` and `2.0.0-beta` are no longer treated as the same version. This sharpens which known vulnerabilities name a pre-release build seen on a target, at a version range's pre-release boundary.
- **Source-code scanning finds XML external entity injection in PHP.** Request data parsed by `simplexml_load_string` or `DOMDocument::loadXML`/`loadHTML` with `LIBXML_NOENT` or `LIBXML_DTDLOAD` turned on is reported as CWE-611: those options let the XML pull in a local file or a URL. XML parsed without them (libxml is safe by default), and a fixed document, are unaffected.
- **A `.toString()` no longer hides a cross-site scripting flaw in JavaScript.** `toString()` returns the value unchanged, so `el.innerHTML = location.hash.toString()` is now reported like the value without it; the call only passes the taint on, it does not make it safe for the page.
- **A PHP check written the way the manual recommends is now read correctly.** Rejecting bad input with the explicit comparison form — `filter_var(...) === false`, `ctype_digit(...) === false`, `in_array(...) === false`, `preg_match(...) == 0` and the like, then leaving — no longer leaves a false finding on the value used afterwards. The acceptance form (`preg_match(...) === 1`, `filter_var(...) !== false`) is read the same way, so an unanchored pattern or a sanitising filter still does not clear the value. Both came from one gap in how a guard compared against a fixed result was understood.
- **Source-code scanning finds Velocity template injection in Java.** Request data reaching a Velocity `evaluate` (the string the engine renders, its last argument) is reported as CWE-1336: Velocity renders attacker text as a template, which runs as code. The call is recognised only on a Velocity engine (`Velocity.evaluate`, `velocityEngine.evaluate`), so an unrelated `evaluate` is left alone; a fixed template is unaffected.
- **Source-code scanning finds Smarty template injection in PHP.** Request data reaching a Smarty `display` or `fetch` on a `string:` or `eval:` resource is reported as CWE-1336: those resources compile the string as a template, so attacker text runs as template code. A template loaded from a file name, and a fixed `string:` template, are unaffected.
- **A `filter_var` URL check no longer hides a server-side request forgery or open redirect in PHP.** `filter_var($u, FILTER_VALIDATE_URL)` (and `FILTER_VALIDATE_IP`, `_DOMAIN`, `_MAC`) only confirms the shape of a value: the result can still name an internal host, point at another site, or carry a quote into a query, so it is now treated as a weak check that clears nothing. A scalar validator (`FILTER_VALIDATE_INT`, `_FLOAT`, `_BOOLEAN`) and a format validator that rejects dangerous characters (`FILTER_VALIDATE_EMAIL`) still clear the value as before.
- **Source-code scanning finds expression-language injection in Java.** Request data read into a SpEL or OGNL `parseExpression`, or an OGNL or MVEL evaluation call, is reported as CWE-917: these parse attacker text into an expression that reaches application objects and, through them, arbitrary code (the Spring expression-injection family). A fixed expression, or an `eval` on a script engine (still CWE-95), is unaffected.
- **Source-code scanning catches a path-traversal check that only looks right.** A Python `path.is_relative_to(base)` guard no longer clears a request-built path unless that path was resolved first (`.resolve()`, `realpath`, `abspath`, `normpath`): the check is purely textual, so on an unresolved path `../` still climbs out of the folder and the check passes. The correct pattern, resolve then check, is still read as safe, including when the resolved value is held in a variable.
- **The known-vulnerability lookup for a seen version is more accurate.** A CVE's severity now follows the newest CVSS version NVD gives it (4.0 over 3.1 over 3.0 over 2.0), so a record scored under both no longer shows the older, often lower, rating; and a version named by an open-ended range, "from 8.0.0 on" with no fix published yet, is no longer missed, only a record that names no version at all is left out.
- **A scan no longer repeats a request to an address that is not there.** Once a method and path answered 404, later signatures get that answer without a request, and a signature with a payload list sends one request first instead of the whole list. On a site without WordPress, a login-guessing signature now sends one request to `/wp-login.php`, not one per password. Pages the crawler found are always asked.
- **Signatures written for a product the site does not run are left out.** The scan checks for WordPress, Joomla, Drupal, Magento, PrestaShop, TYPO3, Moodle and OpenCart before the signatures start, and skips the signatures tagged for the ones it did not find (more than 1,200 of the community library for WordPress alone). The log says how many were left out; `signatures.selection: "all"` runs every one.
- **Choosing a page of a finished scan shows the requests sent to it.** The list knew only the scan's last 200 requests, so a page the crawler had read earlier said "Nothing sent yet". Its requests now come from the history, and when they were not kept, it says so.
- **The signature library stays quick with thousands of signatures.** It loads as you scroll, and you can tick signatures or select all that match a search, then turn them on or off, or delete your own.
- **More than 9,000 signatures from Nuclei and Jaeles ship with Phantom**, sorted by topic. They start off; turn on the ones or the groups you need ([Signatures](./signatures/index.md#built-in-and-custom-signatures)). The first start after the update takes longer while they are loaded.
- **Jaeles signatures and whole folders of Nuclei templates can be converted.** `python -m scripts.convert_templates` writes them as Phantom signatures, lists what it left out and why, and adds them to the library with `--install` ([Nuclei templates](./signatures/nuclei.md)).
- **A scan opens the pages behind a menu by default.** The crawler setting that posts a menu form to read the pages it opens is now on in the built-in defaults, so a scan started through the API, by an agent or from CI reaches a site's deeper pages on its own, as a scan from the new-scan form already did.
- **The injection engines now test the forms the crawl found.** They read a form's fields under the name the crawler records them by, so reflected-input, SQL injection, open-redirect, template-injection and path-traversal checks reach every form parameter, not only query-string parameters. Pages whose inputs are a POST or GET form (a search box, a login, a comment field) were being skipped.
- **Form inputs are no longer crowded out of injection testing on a busy target.** Each engine tests at most a fixed number of parameters; the query parameters the crawl found were all queued before any form field, so on a target with that many query parameters the form fields were never reached by the SQL injection, open-redirect, traversal and template-injection checks. Query and form probes are now interleaved, so form inputs always get their share.
- **The source-code scan catches more and misreports less.** JavaScript that appends request data to a page or an address with `+=` (`el.innerHTML += …`, `location.href += …`) is now followed, a common cross-site-scripting and open-redirect shape that was missed; Java no longer reports writing request data to the console (`System.out`) as reflected XSS; and a single file that cannot be parsed can no longer stop the scan of a whole source archive.
- **A mix of escaped and unescaped request data in one value is caught again in Java and JavaScript source.** When a value was built by joining parts with `+` and one part was escaped, the whole value was treated as safe, so an unescaped part was missed — `response.getWriter().write(htmlEscape(other) + q)` in Java, `el.innerHTML = encodeURIComponent(a) + location.hash` in JavaScript. Each part is now weighed on its own, so the tainted, unescaped one still raises the finding (CWE-79, CWE-601), while a value whose tainted part really is escaped stays clear.
- **Path traversal in Java now covers the base-and-name file form, and SQL injection a statement named `st` or `stmt`.** `new File(baseDir, name)` and `Paths.get(baseDir, name)` with a request-controlled name — the textbook traversal shape — were missed because only the first argument was read; every argument is now followed (CWE-22). `st.execute(...)`/`stmt.execute(...)`, the usual short names for a JDBC statement, are now recognised as SQL sinks like `statement` already was (CWE-89).
- **Server-side request forgery in JavaScript now follows a built-up address and a value taken through a variable, not only a bare request value.** A request-controlled host joined into the address — `axios.get("http://" + req.query.host + "/x")` or a template literal `` fetch(`http://${req.query.host}/x`) `` — and a request value carried through one local variable (`const u = req.query.url; fetch(u)`, destructuring included) are now reported (CWE-918); before, only a value read straight from the request (`fetch(req.query.url)`) was. A fixed host with a request-controlled path, a `fetch` in the browser, and an address from a browser source held in a variable are still left alone.
- **The open-redirect check in JavaScript source stops crying wolf over a redirect that stays on this site or on a fixed host.** `location.href = "/go?u=" + location.search` or `location.assign("https://site.com/p/" + location.hash)` is no longer reported, because the leading text pins the path or the host and the request data can only choose the query. A lead that leaves the host open is still caught: a bare `"//"`, `"/"` or backslash, a scheme with no host yet (`"https://"`), or a bare scheme (`"https:"`) — the usual bypasses — all still raise CWE-601, matching what the Python and PHP analyzers already did.
- **A weak check no longer hides a vulnerability in Python source.** Guarding a value with `str.startswith` — for example `if nxt.startswith('/')` before a redirect — was treated as making it safe, but it leaves the rest of the value under the attacker's control (`//evil.com` passes the check), so such open redirects, path traversals and injections were missed. `startswith` is no longer accepted as a guard, and neither is `re.match` with a pattern that is not anchored at the end (`re.match('[a-z]+', value)` only checks the start, so `abc; drop` passes). A whole-value check (`isdigit`, `re.fullmatch`, an anchored `re.match('…$', value)`, `is_safe_url`, an allow-list) still clears the value. PHP source now applies the same rule: a `preg_match` counts as a guard only when its pattern is anchored at the end (`/^[a-z]+$/`, not `/^[a-z]+/`), and a `filter_var` only when it validates (`FILTER_VALIDATE_*`) rather than sanitises.
- **Template injection is now found in JavaScript and PHP source.** Request data used as the template itself — `nunjucks.renderString`, `ejs.render`, `pug.compile`, `Handlebars.compile`, lodash `_.template` or `mustache.render` in Node, and Twig's `createTemplate` in PHP — is reported (CWE-1336), as the Python analyzer already did for Jinja. A fixed template with request data as its variables, and rendering a view by name (`res.render(req.query.view)`), are left alone.
- **Unsafe deserialization is now found in Java and JavaScript source.** Request data that reaches `new ObjectInputStream`, `new XMLDecoder`, `XStream.fromXML` or a SnakeYAML `load` in Java, or `unserialize` (the `node-serialize` family) in Node, is reported (CWE-502) — a flagship remote-code-execution weakness the Python analyzer already caught. Deserializing a file or a fixed string, binding with Jackson (`readValue`), and `JSON.parse` are left alone.
- **The SQL-injection check in JavaScript and Java source no longer flags a receiver that only looks like a database by accident.** A call such as `feedback.query(…)` or `disconnect.query(…)` was reported because the name contains `db` or `conn`, though neither is a database handle. The database-token match now ignores a token that survives only inside such a word, so a real handle (`db`, `dbPool`, even `dbFeedback`) is still caught while the incidental match is dropped.
- **The page of a scan is built around what it found.** The top is one line instead of a quarter of the window, the list and the finding use the whole height, and a finding opens with its proof: what was sent, what came back and the payload marked in both.
- **A scan says what it did not cover, and what to do about it.** **Insufficient coverage** and the other outcomes now come with each gap in plain words and a button that closes it, under the findings and on a new **Coverage** tab, which also shows how the site answered, how the signature checks ended and the numbers that used to be in Setup.
- **Hundreds of findings stay readable in a scan.** The list groups them by weakness, searches, narrows to one severity and follows the arrow keys.
- **The status, confidence and next step of a finding stay in sight** while you read it, on the Findings and Targets pages too, and reading a finding is translated in the Russian interface.
- The Scans list and the top of a scan (status, actions, tabs, outcome and severity counts) are translated in the Russian interface.
- The stages of a scan are translated in the Russian interface, and the SQL injection check has one name everywhere.
- On a narrow screen the Findings list says which cookie or detail a row is about.
- A route with an identifier in its path (`/orders/1`, `/orders/2`) is now tested once, not once for every value the site links to.
- The built-in checks share one stage on the scan page, which names the one at work and how many ran, so stage names are readable again; the setup of a scan lists them by name instead of `ssti` or `traversal`.
- The list of refused hosts now holds only hosts the site led to. Hosts a check named itself, as a redirect or SSRF test does, and malformed ones are left out.
- The site of a scan no longer lists the test values of the built-in checks (`/user/7 AND 1=1`) as pages.
- Reflected XSS in a path segment is recorded at the address the crawl saw, not at the one with the random marker, so a later scan finds the same finding again.
- Cookies missing the same flags are now one entry in Findings with a place for each cookie.
- The reflected-input engine now also places its marker in request headers an application often echoes (Referer, User-Agent, forwarding headers), catching reflected XSS delivered through a header.
- The true/false SQL-injection reading now ignores long per-request tokens (a CSRF field, a nonce) when comparing pages, so a real finding is no longer masked on an authenticated or token-heavy page.
- The crawler now tests identifier-like path segments (UUIDs, hashes, letter-and-digit tokens), not only purely numeric ones, for reflected XSS and SQL injection, while leaving plain route words alone.
- The security-header engine now checks the flags of every cookie the crawl saw, not only the landing page, so a session cookie set at login is assessed; each cookie is reported once.
- A new template-injection engine, in the default pipeline, tests each parameter the crawl found for an arithmetic expression the server evaluates, reported from the computed result without a signature.
- A new path-traversal engine, in the default pipeline, tests each parameter the crawl found for reading a file outside the web root, reported from the disclosed file (`/etc/passwd`, `win.ini`) without a signature.
- A new open-redirect engine, in the default pipeline, tests each parameter the crawl found for a redirect it controls to an unrelated host, reported from the `Location` header without a signature.
- The database-injection engine now tests each top-level field of a JSON request body seen in the proxy traffic, so a scan reaches a JSON API on its own, without a signature.
- Reflected-XSS testing now also marks numeric path segments (the `7` in `/user/7`), not only query and form parameters.
- Database-injection testing now reaches numeric path segments too — the `42` in `/product/42`, a value a REST route often puts straight into a query — not only query and form parameters.
- The scanner now finds SQL injection on its own, without a signature: it tests each parameter with the value the crawl saw in it — adding a quote-closing value and an always-true against an always-false condition — and reports a database error or a true/false page split, guarded against pages that merely reflect the value or change on their own.
- The scanner now reads a target's own response for missing security headers (HSTS, Content-Security-Policy, nosniff, a frame guard) and cookies set without Secure, HttpOnly or SameSite, and reports each on its own, without a signature.
- A scan keeps a token or cookie session verified from what the site answers behind it (an API that returns 401 to a stranger), not only from its landing page, so it stays signed in on single-page and API apps instead of warning that the session may have expired.
- The scanner now finds reflected cross-site scripting on its own, without a signature: it marks each parameter the crawl found and reports where the answer reflects it unescaped.
- Active scans fuzz the parameters the crawl found instead of also guessing generic ones, so a scan of a known site sends far fewer off-target requests.
- New scan adds a test account in place: paste its Cookie or Authorization header under More options, and the scan signs in as it. A half-filled form is kept when you leave it; Cancel clears it.
- Every scan with new findings has its own notification; two scans of one host no longer hide each other's result. Quiet hours no longer let a repeat change a notification you already see, and ending them early shows the held ones at once.
- A scan that found no parameters to test says so, instead of only reporting no findings.
- The cross-origin policy is also checked at the API addresses you opened while signed in, not only at guessed ones.
- **Run again asks about extra headers.** The old values are filled in, to keep or change before the scan starts.
- A site's front page that prints example addresses beside its sign-in form is no longer reported as broken access control.
- A scan of an application that signs in with a token learns from its API whether the session works, instead of warning that it may have expired.
- A new scan's page opens at once instead of showing No scans yet first.
- **A signed-out scan says what it could not reach.** When addresses answer 401 and the scan had no account, the scan page and its log say how many asked for a sign-in.
- **A finding shown by headers carries its proof.** Checks such as the cross-origin policy keep the response headers that matched and the header they sent, so the evidence, the report, **Copy as cURL** and **Retest** all repeat the same request.
- **A scan no longer hides what your own browsing showed.** Leads under Already in your traffic read your requests first, and a scan's requests after them.
- A scan's Setup names the extra headers it sent.
- **Secrets in a scanner's proof are masked in every export.** The payload and matched text added to reports were masked in Markdown but not in HTML, PDF or Word, nor for an agent reading the report. If you exported a report in one of those formats since that proof was added, check it for credentials before sharing it.
- **The report editor shows the scanner matches a report will contain**, with secrets masked, so you can review the proof before exporting.
- **A finding's CVSS editor opens only when you press Edit**, filled with the stored vector. It used to appear empty beneath the score whenever the severity matched it.
- **A report shows a scanner finding's proof, not just where it fired.** Each scanner match in a report now carries the payload that was sent and the text that matched it — the SQL error, the reflected value, the exposed line — beneath the request and its status, so the detailed findings carry the evidence a reader needs to repeat them instead of only an address and a code.
- **Scans test an application's JSON API, not only its query parameters and forms.** When you have browsed a site through the proxy, the signature stage now fuzzes the fields of the JSON request bodies it saw: injection in a `POST` or `PUT` body — how a modern API takes its input — is found the same way, with the same matchers and the same low rate of false alarms. The request bodies come from traffic you captured, so the scan exercises endpoints you have already reached rather than guessing at new ones.
- **A scan says why it ran fewer checks than it has.** A blind out-of-band check — for SSRF or XXE, where the target has to call back to prove itself — is left out until you set a callback address. The Signatures stage now says so on hover and points to Proxy › Callbacks to turn it on, instead of only reading "40 of 41 checks run"; the scan log names the check the same way.
- **The scanner looks for four more exposed secrets.** A scan now flags a
  served AWS credentials file, an `.npmrc` with an auth token, an Apache
  `.htpasswd`, and an IIS `web.config` — each matched by its own contents,
  not just its path, so a catch-all page that answers every request does
  not raise them.
- **New scan warns before you start one outside the scope.** When the scope
  is on, the address field now checks what you type against it and, if the
  scope would refuse it, says so under the field and holds the start button
  — the same check a scan start makes, so the dialog no longer contradicts
  its own "the address has to be in it".
- **The agent no longer offers to exclude a host you asked to include.**
  An agent may only narrow the scope, so its one scope-entry tool adds an
  exclusion; asked to add a host to scope it could reach for that tool and
  propose the opposite. The tool now says plainly that it excludes, that
  widening is yours alone, and that it must send you to Overview -> Scope
  instead — and the refusal you see if it still tries says the same.
- **A target's line in the list no longer lags its scope.** The name shows
  the host and the ports the scope covers; the line beneath it now shows the
  target's own description, and falls back to the scanned origins only when
  there is none — so adding a port to the scope no longer leaves a stale
  single address sitting under a name that already lists both.
- **A finding the agent records never contradicts its own CVSS score.** The
  agent computes the vector, so it now takes the severity straight from what
  the vector rates — it cannot file a 7.5 as "critical" even with a reason,
  because its own vector already fixes the band. Its triage no longer argues
  with its own score, so you can trust a label it set without re-checking the
  arithmetic. A person still overrides the rating deliberately, with a reason,
  and it reads as an adjustment.
- **A hand-set severity reads as an adjustment, not a contradiction.** When
  a finding's severity differs from what its CVSS score would rate it (a
  tester set it lower or higher on purpose, with a reason), the CVSS panel now
  shows the base rating and a line saying the severity was set by hand, so the
  two numbers no longer look like a mistake.
- **A failed agent step always opens to its reason.** A tool call that
  failed or was denied now expands to show its state and message, even when
  the tool returned no detail, so a failure is never just a silent red dot.
- **Ten more detections, each held to the benchmark.** The signature set
  gains CORS that reflects a foreign origin while allowing credentials, an
  exposed `.git/config`, an exposed `.env`, server directory listings, an
  exposed `phpinfo()` page, a served OpenAPI or Swagger specification, an
  open Spring Boot Actuator, a served private key, an exposed SQL dump, and
  an open Apache server-status page. Every built-in must fire on the
  deliberately vulnerable test lab and match nothing on the hardened one, so
  a new check cannot add false positives.
- **A time-based finding is confirmed before it is reported.** A check that
  reports an injection because one request was slow would report a slow page
  the same way. The scanner now asks a second time: it sends the same request
  again and a control that carries a harmless value in place of the delaying
  payload, and keeps the finding only when the delay follows the payload —
  slow with it, quick without it. A confirmed one is marked firm and carries
  both timings as evidence; a page that is merely slow is no longer reported
  ([Scans](../guides/scans.md)).
- **An authenticated scan no longer logs itself out.** A scan given a
  session used to crawl straight into the sign-out link and test the rest
  of the site as a stranger. It now tells from the site's own answers which
  address ends the session — not from the word "logout", so a link named in
  any language or as a number is caught — and leaves it alone. A scan with a
  [session account](../guides/session-profiles.md) that has a login recipe
  signs back in and keeps going; a scan given only a `Cookie` reads one page
  at a time to name the exact address, records it, and skips it next time.
  When the session changes nothing on the site, the scan says so rather than
  testing on as though signed in ([Scans](../guides/scans.md)).
- **A scan also starts from the pages you have already opened.** The
  crawler seeds itself from the GET pages of that site in the HTTP
  history, so an application whose pages hide behind a form or a script
  menu (nothing for a link-following crawler to find) is still covered
  once you have browsed it through the proxy ([Scans](../guides/scans.md)).
- The scan map lights up again when the pointer leaves a page or an idea; the rest used to stay faded.
- Recon of `host:port` tries only that port. It used to scan the common ports of the host too, so an agent asked to look at one service touched its neighbours ([Recon](../guides/recon.md)).
- Phantom stays responsive during a scan. Each request of a scan or an attack searched for a missing package on disk; `sniffio` is now a requirement. After updating, run `python -m pip install -r backend/requirements.txt`.
- Intruder shows and saves the address exactly as it was sent: everything from a `#`, and `../` in a path, used to be missing from the result. A typed payload with a `#` in the address now offers URL-encoding, since most servers ignore what follows it.
- Intruder's results say when no row matches the filters and when a status is not a status code.
- **A scan that starts on a page inside a site tests the parameters it found.**
  Started from `/orders`, it asked `/orders/search?q=` for a parameter found on
  `/search`, so nothing it had discovered was really tested. Scans started from
  the root of a site were right.

### Findings

- **The same route comparison now also reads JavaScript and TypeScript, for an Express app or router made in the same file.** `const app = express(); app.get('/path', handler)`, `express.Router()`, and a `Router` imported straight from `express` (plain or destructured, aliased or not) are all traced to find the local name an app or router is bound to; a call on that name with one of `.get`/`.post`/`.put`/`.patch`/`.delete` and a literal path starting with `/` is read the same way a Python decorator is, including a TypeScript type annotation on the declaration (`const router: Router = ...`). A router or app received only as a function's own parameter — the common pattern for a route module split into its own file — is not traced, since guessing from a parameter's name alone is not a signal this project trusts; Express's chained `.route(path).get(...)` form and its `.use()` sub-router mounting are left out for the same reason `include_router` is. See [Findings](../guides/findings.md#source-code).
- **Checking a Python project's source code now notes which of its own Flask or FastAPI routes a scan or the proxy has actually reached.** A route named with `@app.route(...)`, `@app.get(...)`/`.post`/`.put`/`.patch`/`.delete`, or `@router.api_route(...)` with a literal `methods=` list is read from the code (its path normalized to the same `{id}` template form the asset graph already uses) and compared against the endpoints already recorded on the target, by method and path. **Check source code…**'s preview then notes a route not yet reached and an endpoint that answers but matches no route the check found, alongside its other notes — never as a finding, since a route's existence is not itself a weakness. A dynamically built path or method list, a decorator this does not recognize, a route mounted through `include_router`, and every other language are left out rather than guessed at; nothing is said at all when the code holds no recognized route. See [Findings](../guides/findings.md#source-code).
- **A finding read from a checked Git repository now cites the exact commit it came from, alongside its file and line.** A branch or tag name can move after it was checked, so `POST /code-sources/{id}/check` resolves the ref to the one commit it names at the time of the clone (`git rev-parse <ref>^{commit}`) and that commit is folded into the finding's description (next to the existing `read from the code, not tried on the running application` sentence) and into its `evidence.code.commit`, alongside the already-recorded `evidence.code.place`. An uploaded zip has no repository behind it, so its findings cite no commit, as before. See [Findings](../guides/findings.md#source-code).
- **A tentative finding is called out wherever its facts are shown, not only on the finding itself.** A version match or another suspected lead already carried `confidence: tentative`, apart from a `firm` or `certain` proven finding — but a generated report never said so. The Markdown, HTML and DOCX exports now add a Confidence line to a tentative finding's facts (unchanged for `firm`/`certain`), the standalone printable HTML/PDF page shows the same callout in its finding head, and the report editor tags a tentative finding next to its severity and status. See [Report Studio](../guides/reports.md#rendering).
- **Checking Python source code now follows a value across a function call, not only inside the one function that reads it.** A call like `helper(request.args["q"])` walks `helper`'s own body with its matching parameter seeded as tainted, across as many such calls as it takes to reach a call that must not receive it as is — a login handler that forwards the request on to a plain helper function is no longer missed just because the helper itself never names `request`. A method call (`self.helper(...)`) and a value forwarded through `*args`/`**kwargs` are not followed; a cycle (a function that, directly or through others, calls itself) is recognized and stopped rather than followed forever. See [Findings](../guides/findings.md#source-code).
- **PHP gets the same cross-function follow.** A call like `helper($_GET['q'])` to a plain function the file defines at top level walks `helper`'s own body with its matching parameter seeded, the same as Python; a method call (`$this->helper(...)`), a value passed through `...$values`, and a name declared more than once at the top level are not followed. JavaScript/TypeScript and Java stay function-local for now. See [Findings](../guides/findings.md#source-code).
- **JavaScript and TypeScript get the same cross-function follow.** A call like `helper(req.query.id)` to a plain function or a named arrow the file defines at top level walks `helper`'s own body with its matching parameter seeded; a method call (`this.helper(...)`, `obj.helper(...)`), a rest or destructured parameter, and a name declared more than once at the top level are not followed. Along the way, three pre-existing bugs this depended on being correct are fixed: a finding inside a named function used to be attributed to whichever outer context's walk reached it first (often `"the module"`, never the function it was really in) rather than to the function itself; a `function`, `class` or block with no trailing semicolon used to swallow the statement right after it into its own header, silently losing that statement's own taint tracking; and a TypeScript return-type annotation (`function f(x: string): void { ... }`) used to hide the declaration and its body from this analysis entirely, rather than only from a call that reaches it. Java stays function-local for now. See [Findings](../guides/findings.md#source-code).
- **Dependencies can be read from a CycloneDX or SPDX bill of materials, not only a lock file.** `POST /findings/import` takes `format: "sbom"` on a standalone document, and **Check source code…** reads a `bom.json`, `*.cdx.json` or `*.spdx.json` found in the project the same way it already read a lock file — sniffed by its `bomFormat` or `spdxVersion`, not its file name. Each component or package is matched to an OSV ecosystem by its own package URL, which reaches four more ecosystems than a lock file alone carries: Go, Maven, RubyGems and NuGet, alongside npm, PyPI, Composer and Cargo; a component with no package URL is left out rather than guessed at. See [Findings](../guides/findings.md#dependencies).
- **A Git repository can be checked for source code over SSH, not only HTTPS.** An `ssh://user@host/path` or scp-style `user@host:path` URL is accepted alongside `https://`, with a private key in place of the HTTPS username and token — either credential kept encrypted with the configuration key, and a credential for the wrong transport silently ignored rather than saved against the wrong URL. The host's key is pinned the first time an SSH source is checked (`ssh-keyscan`, trust on first use) and verified against that same pinned value on every later check, which refuses rather than silently trusting a key that changed. See [Findings](../guides/findings.md#source-code).
- **A Git repository can be checked for source code the same way as an uploaded zip.** The **Check source code…** modal has a **Git repository** tab: add one inline (an HTTPS URL and, for a private one, a username and a token, kept encrypted with the configuration key), pick a branch, tag or commit, and preview before saving. `POST /code-sources` saves the repository and `POST /code-sources/{id}/check` clones the ref — bare, without a working tree, so no hook or build script of it ever runs — and reads it through the same secrets, unsafe-input and known-vulnerable-package checks as an uploaded zip. See [Findings](../guides/findings.md#source-code).
- **A target's page can check a project's source code for you.** **More ›
  Check source code…** takes a zip (at most 30 MB), previews the secrets,
  unsafe-input flows and known-vulnerable packages it finds, and saves them as
  findings once you confirm. The scan it reads from already existed
  (`POST /findings/source`); only the interface for it was missing. See
  [Findings](../guides/findings.md#source-code).

### Interface

- **The 404 page and the Overview dashboard follow the chosen language.** The "there is no such page" screen, the Overview, Scope, Rules and Summary tabs, and the "cannot load your research" error now translate instead of staying in English.
- **The annotation bar's buttons are labelled and translated.** The tag button keeps an accessible name once a bookmark, tags or a note are present, instead of collapsing to an unlabelled icon for screen-reader and keyboard users, and the bar's bookmark, tag and note controls now follow the chosen language.
- **Credential masking now recognises GitHub fine-grained and GitLab tokens.** Everywhere Phantom masks secrets — the interface, report and note exports, scanner proof, and what an agent reads over MCP — it now also catches GitHub fine-grained personal access tokens (`github_pat_…`) and GitLab tokens (`glpat-…`) alongside the formats it already knew (classic GitHub, AWS, Slack, Stripe, Google, OpenAI keys, JWTs and PEM private keys). The server and interface rules stay in step through shared test vectors.
- **The Findings page is gone.** Findings are read on their target's page, in the scan that found them and in the Overview, and a link to a finding (old `/findings` links included) opens it on its target. The page's export, import, duplicate review, bulk changes and observations are no longer in the interface; REST and MCP still have them.
- **Note folders are in plain sight.** The notes sidebar has a Folders heading with a + button and a folder button beside the pencil, and empty folders are shown. The open note shows its folder under the title; that menu moves it to another folder or a new one, and offers the workspace's targets as folder names.
- **A long group of findings no longer pushes the rest off the screen.** Findings and a target show the first five places of a weakness and the rest on request. A heading carries the colour of its severity, and names the site once when every place is on it.
- **Targets lists the riskiest first**, and shows open findings as one bar with their total. The counts could run over the next column before.
- **Overview is in the sidebar itself**, not behind More. It shows open findings by severity and the worst weaknesses instead of single findings, and joins repeated failed scans of one address into one line.
- **Discovered lists assets by site.** Each host and port is named once with everything found on it below, folds, and shows its first ten rows.
- **The scan map shows where the findings are**: each page carries their number in the colour of the worst, and those pages come first. Without research ideas the map is compact and can be read in a narrow window.
- **Proxy History gives Path more room.** Host takes only what its longest name needs, and the query is quieter than the path.
- **Pages share one heading size and two widths**, and groups open and close smoothly.
- **The pages of Targets are open in the sidebar.** Added, Discovered and Recon are listed under Targets from the start; the arrow folds them, and that is remembered.
- **A signature's check count includes the ones inside each request.** The Signatures editor footer counted only matchers written at the top level, so a signature that keeps its matchers inside a request — as most do — read "0 matchers" while plainly having them. It now counts the matchers wherever they sit.
- **Saving a renamed signature names the new name.** The success toast showed the name the signature had before the edit; it now names the one you saved.
- **Exports say they mask known credentials, not every secret.** A report or note export masks the credentials Phantom recognises — captured authorization, cookies, tokens and named secret fields — but it cannot catch a secret you typed into a finding's own text. The export notice and menu now say "known credentials masked" and warn that a secret you typed may not be caught, instead of implying everything is scrubbed.
- **A findings filter you set stays put when nothing matches it.** Filter the findings by a status, then change the last finding that had it, and the filter keeps its proper name and stays in the menu so you can clear it, instead of dropping to the raw value and vanishing from the list.
- **Programs is there when you need it.** HackerOne and Bugcrowd connect in Settings › Programs, and the page joins the menu with the first account ([Programs](../guides/programs.md)). "In use" now marks only the program you follow; it used to mark them all, which hid **Use this scope**.
- New scan asks for less: stages, severities, tags, crawl depth, page limit and parallel requests come from the profile, or from Settings › Scans, where tags can now be set too.
- The approvals entry of the message field says **Required** or **Off**.
- New scan: a refused address (out of scope, for instance) now shows under the Address field instead of at the foot of the dialog, and Start scan stays off until the address is a real one.
- New target: when the address is already a target, it is said under the field and Add target is off, instead of the button staying active on a blocked add.
- A note saved with no title of its own takes its first line as the title instead of “Untitled”.
- The "allowed without asking" count on a connection's access no longer reads more than the total (it counted inert entries, such as Bridge plumbing, that have no switch).
- The research browser screen now says plainly that your own browsing goes straight to History, and that staying in scope and asking before a side effect is the agent's part — your manual navigation is not held to scope.
- The top of a scan's page takes less room: pages and time stand in the line under its address, and risk beside the findings. The latest run on the Scans page is shorter the same way.
- While Phantom starts, a page shows its outline instead of an empty space.
- Settings says that Russian covers part of the interface so far.
- Overview and its tabs share one layout. The figures are one strip, a finding shows its severity as bars and its host with the port, the scope's two lists stand side by side, rules and data policy are rows with their control on the right, and their save buttons appear once something is changed. Summary shows how the open findings divide by severity.
- With no AI connected, **Settings → AI & Agents** offers the two ways to connect as plain rows named by what they do.
- **A scan's progress is one quiet line.** Each stage fills its part of it and
  then says what it did, with the findings by severity beside it. The Scans
  page also shows the right stage of a paused scan after a reload.
- **Intruder says when it changes a number.** A rate or another option outside
  its range still becomes the nearest allowed value, now with the range shown.
- **An agent's steps are in view while it works.** The newest ones show as
  they happen, each with what it sends and how it went, and fold into one line
  when the answer is there.
- **Taking an address out of scope stops a scan of it.** The scope was read
  only when a scan started. It is now followed until the end: an excluded
  host gets no further request, a scan whose own address is excluded stops
  and says why, and the stop is listed under Recent decisions.
- **A scan keeps what it found.** A finding you resolved or dismissed
  disappeared from the record of scans that saw it again and showed several
  times as new in their Changes tab, and a scan stopped half way lost matches
  it already had.
- A note's file takes the note's first title instead of staying
  `Untitled.md`; a target's severity breakdown and its endpoints count open findings only; the
  Scope page no longer says there are no rules while it is reading them.
- **A login recipe can repeat a sign-in through another service.** Drafted
  steps kept the state, CSRF token and redirect address of the day they were
  captured. They are now taken from each new answer, and a value such as a
  password with `&` or `+` is encoded the way the form or JSON body needs.
- **Intruder starts with what is on screen.** An edit made just before Start
  was left out: an attack could go to the old port, with the old payloads or
  the old rate. Start now saves first, checks again, and sends nothing when
  the last edit cannot be saved. The Host header follows the address.
- **A target's description saves itself**, like notes do.
- **History keeps its search and filters** while you use another proxy tool,
  and says when an operator such as `status:` holds a value it cannot use.
- **Reports notice contradictions**: a finding outside the scope the report
  names, and a finding number it does not have.
- An agent's request that the scope refuses is refused at once instead of
  asking you first. Comparer puts HTML and XML on lines. Why a finding could
  not be recorded is shown above the button.
- **Always allow is for one tool.** It used to stop every question in the
  conversation. Now it approves the call and later calls of that tool there;
  everything else still asks. A chip under the draft names what is allowed,
  and one click asks again. Running everything without asking is still a
  choice in the approvals menu.
- The conversation's header says "1 running" while the agent works and
  "1 waiting" only when it needs you, the sharing switch says what it shares,
  and a stray bracket is no longer shown as an answer.
- **Passwords in a form are hidden in Pretty too.** The formatted view of a
  sign-in request showed them; every other view already hid them.
- **Repeater says where an answer came from.** After the address of a tab
  changes, the last answer names the address it came from. The tab you had
  open is open again after a reload.
- **A refused proof starts nothing.** With active testing off, Prove it in the
  browser no longer opens the browser and capture before it says no.
- A paused scan shows its true progress at once, the scan list says how many
  pages were crawled, the penetration test report says which systems were
  agreed for testing, and a finding's address has to look like one.
- **A bug an agent recorded is not recorded again by a scan.** `/product?id=1`
  and `/product` with the parameter `id` are now the same place: the scan
  confirms the finding and adds its proof. A new report says when two chosen
  findings look the same.
- **Repeater helps with the first line.** When a header slipped onto it, or
  the path has spaces, a button splits the line or encodes the path; without
  a click it is still sent as written. Selecting a line with a triple click
  no longer takes its line break.
- **Approval cards always read the same**: method and address first, then the
  rest. A masked password or a long body no longer turned the card into raw
  JSON.
- **Nuclei templates can be imported**, one file or a zip of thousands. You
  see first what comes in, what is left out and why, and how many requests
  it adds. See [Nuclei templates](./signatures/nuclei.md).
- **Conditions in signatures are whole expressions**: `&&`, `||`, `!`,
  functions, header names, response time and earlier answers
  (`status_code_1`). See [Conditions](./signatures/variables.md#conditions).
- **The two 403 bypass signatures work.** Their condition was never true, so
  they never reported anything. They now compare with the plain request
  first. A request that got no answer no longer matches any signature.
- **A group of signatures has a menu** to turn all it lists on or off, or
  delete them.
- After you deny an agent's request, the next one also offers **Stop
  agent**. New target keeps its buttons in place as you type, and a scope
  rule has a cross that removes it.
- **A scan counts what it shows.** Its page and its Site tab now give the
  same number of pages and parameters; addresses that were only tried are
  in the hint.
- **Targets list real parameters only.** Names a scan guessed and pieces of
  its payloads no longer count as a site's parameters. The first sync after
  the update clears those already there.
- **New scan checks its numbers where you type them**, in plain words, and
  says when the address has to be in scope.
- **A workflow's log says what each step did**, and **Try it** what it would
  do, with the counts and the text of the notification.
- A new note's title field starts empty; a due date set by Phantom is no
  longer logged as yours; pages open without waiting for an animation.

- **Ask first asks.** With a model that was given everything, a conversation
  set to Ask first still ran the calls allowed for good in its settings. It
  now waits for every one, and new conversations keep asking once you chose
  so. For other models the menu says how many kinds of calls are exempt.
- **Agents can say why a severity was chosen** when they record a finding,
  not only when they update it.
- **Re-test sends the finding's request again.** It says whether the recorded
  proof came back, links to the new request and keeps the outcome in History.
  A new scan of the target is a separate item, Scan the target again.
- **A second port of a host can be added.** Adding `127.0.0.1:8199` when
  `127.0.0.1:8198` is a target puts the port in the scope of that target,
  which is shown with both; before, it was refused.
- **Every match carries its own proof.** A signature that sends several
  payloads looked for the last one in every answer, so earlier matches had no
  proof; each now shows the payload it sent.
- **Messages are shown whole.** A long refusal wraps and stays long enough to
  be read.
- **A scan can be limited to so many requests a second.** The new-scan form
  has a Requests per second field, and scan defaults keep one. The crawl,
  signatures, access control and research all keep to it.
- **Requests a scan sends are recorded whole.** History now has their Host,
  User-Agent and other headers; before, only those the scan added.
- **A typed port stays with the target.** Adding `127.0.0.1:8098` limits
  testing to that port unless you untick it, and the target is shown as
  `127.0.0.1:8098`. A target meant on every port says so.
- **The crawler follows API calls made through a base address.** When a
  script calls `fetch('/api' + path)` or sets a `baseURL`, its paths are
  also tried under that base, so the API of a single-page application is
  found and its parameters are tested.
- **A wrong daily budget never lifts the limit.** A negative number, zero
  or text in Daily request budget is refused with the reason, and the saved
  limit stays; before, it was saved as no limit.
- **Scope refusals are in the decision log.** A Repeater send, scan, attack,
  replay or browser visit the scope refuses is listed under Recent
  decisions, and every row names the port.
- **Guessed paths are no longer endpoints.** A path a scan or an attack
  tried that answered 404 or 410, or not at all, stays out of Discovered.
  Rebuild the inventory once to drop those already there.
- **A scanned target shows its endpoints at once.** The target page reads new
  traffic into the inventory itself instead of waiting for a visit to
  Discovered.
- **A finding on another host is pointed out.** Record finding says when the
  affected address does not belong to the chosen target.
- **Smaller fixes.** Pages crawled counts the pages that answered, with the
  addresses tried beside it; the open proxy tool stays in the address; New
  scan says why an address is not accepted; an unknown target says so; an
  attack named after its request follows it.
- **The assistant tests behind the login without the password.** It replays
  a captured authenticated request, and Phantom restores the real session
  for it, so it checks authenticated endpoints, broken object access (IDOR)
  and privilege escalation without ever handling a token or cookie. A new
  skill, Authenticated and access-control testing, guides it.
- **The assistant reads the whole findings list.** The list it works from
  gives a short row per finding instead of the full record, so a large
  workspace is no longer cut off and counts stay right; it opens a finding
  for its evidence.
- **Duplicates group across the scanner and the assistant.** Two findings of
  the same weakness at the same place are offered as one group to merge even
  when the scanner and the assistant titled them differently.
- **A crawl keeps to its page budget.** The crawler no longer fetches a few
  pages past the limit when it reads several at once; it stops exactly at
  the number the scan allows.
- **The assistant is pressed to stop once its work is done.** After a long
  run of function calls it is told, more firmly as the rounds climb, not to
  open new work and to write its answer from what it has, so a finished task
  does not keep running.
- **Connecting a model says where your data goes.** The connect step states
  plainly that a model on your machine or network keeps your traffic,
  findings and questions on it, and that a remote one receives them over the
  internet, so you can tell at a glance whether anything leaves.
- **Evidence keeps the response's own characters.** A page that does not
  declare its character set is read as UTF-8, so an ellipsis or an accented
  letter in a finding's evidence shows as itself, not as mojibake.
- **The reply-done announcement reads as words.** The spoken "reply
  complete" line names the research objects in plain words instead of their
  raw `[[kind:id]]` markup.
- **The reply-done announcement stays on the conversation you are in.** A
  reply finishing in a background conversation, such as a finding's "ask the
  agent" check, no longer speaks its text over the conversation on screen.
- **Adding a target says what a port does.** Type a scheme or a port in the
  new-target box and a note explains that a target covers the whole host, so
  the port is dropped there and ports are restricted under Scope instead — no
  more wondering where the port you typed went.
- **Intruder and Access check tell the truth about scope.** When scope is
  off, their opening note says plainly that requests can reach any host and
  points you to Scope, instead of promising that every request stays in
  scope when nothing is confining it. With scope on, the promise stands.
- **Cancelling a scan shows the moment you ask.** The scan header switches to
  "Stopping…" and drops its Pause and Cancel buttons as soon as you cancel,
  rather than showing a live "running" timer until the next page load.
- **A new note is ready to type in.** Opening a blank note puts the cursor in
  its body, so the first words you type land instead of being dropped until
  you click into it.
- **Sending HTTPS to a plain HTTP server says so.** A request, attack or scan
  that speaks TLS to a server answering in plain HTTP now returns a clear
  message — the host answered without TLS, switch to http:// — instead of a
  raw "WRONG_VERSION_NUMBER" error, and the Intruder stops retrying it.
- **A new scan guesses the right scheme for your machine.** When a target has
  no captured traffic and no port to go on, the start URL now fills in as
  http:// for this machine or a bare IP and https:// for a name, matching how
  a typed address is read, instead of always defaulting to https://.
- **A scope entry that can match nothing is refused.** Numbers joined by
  dots that are not a real IPv4 address, such as 127.0.0.1127.0.0.1, and
  names ending in a number are no longer saved as scope entries.
- **Adding to the scope has a button.** The scope fields show Add while you
  type, and the line below says what the entry covers, so it no longer reads
  as a suggestion to pick.
- **A scan starts from the address you added.** A target added with a scheme
  or a port, such as 127.0.0.1:8098, still covers its whole host, but the
  first scan now starts at that address. It is kept in this browser.
- **Enter adds a target.** Pressing Enter in the New target dialog adds it,
  as in the other quick forms.
- **A scan that just started no longer shows a negative time.**
- **Scope is one step away.** The command palette finds Scope and Engagement
  rules, a target shows what the scope lets through and links to it, and the
  empty Intruder and Access check pages open it. Each Overview tab has its
  own address.
- **A new target can be limited to its port.** When the address names a port,
  the New target dialog offers to test only that port: it adds the port to
  Scope and turns Scope on.
- **Blank requests start at your target.** A new Repeater tab or blank
  Intruder attack uses the first host in Scope or the newest target instead
  of example.com.
- **Cross-site scripting is reported where it can run.** Signatures read a
  page the way a browser does, so a payload that comes back encoded, in a
  comment or inside a text field is no longer a finding. Signatures can use
  the same check, the `markup` matcher
  ([Matchers](./signatures/matchers.md)).
- **Browser proof tries the finding's payload.** It opens the address with a
  payload that shows a dialog, instead of the bare address, and attaches the
  picture when code ran.
- **Strict scope holds after an edit.** A request changed in intercept, or by
  a match and replace rule, is checked again on its new address and is not
  sent when that is out of scope.
- **A redirect out of scope keeps its answer.** Repeater and Intruder show
  the response that asked for the redirect and say why it was not followed.
- **The research browser starts capturing by itself** when capturing is off.
- **The assistant is told how input came back.** Results of its requests say
  whether a value ran, was encoded or only shown, and a browser step says
  whether code ran.
- **Counts that agree.** Importing your own export does not repeat scanner
  findings, a comparison lists an issue once, the summary counts URL rules,
  a host appears once in Overview, and the Timeline says how many requests
  it covers and loads older ones.
- **`body:` searches ignore letter case.**
- **Callbacks are set up in the interface.** Proxy › Callbacks asks where
  targets can reach Phantom, with one click for targets on this machine, and
  needs no restart. With it set, scans test every parameter they found for
  blind SSRF and name the one that called back. Agents can make callback URLs and read what reached them
  ([Out-of-band callbacks](../guides/oob.md)).
- **Deleting a target stops its scans.** A target's running or queued scans
  are cancelled before it is deleted, so none keeps sending traffic, and a
  scan's authorization sweep no longer brings a deleted target or finding
  back.
- **A final report is frozen.** A locked report shows and exports the version
  saved when it was finalised, so editing or deleting its findings never
  changes it or makes it contradict itself.
- **The delete-target prompt names the scans** it will remove, not only the
  findings.
- **The in-scope count in the Proxy sidebar matches the history** when scope
  has ports or paths, counting requests rather than whole hosts.
- **The Findings badge counts open findings only,** like the targets table,
  so a resolved finding does not keep it lit.
- **Impossible scope values are refused.** An entry that tries to be an IP
  address or a URL but cannot be one (`999.1.1.1`, `http://[bad`) is an
  error, not kept as free text.
- **A finding's affected URL cannot be a `javascript:`, `data:` or
  `vbscript:` URL.**
- **An assistant never ends in silence.** A model that finishes without any
  text is asked for its answer, and you are told when none comes.
- **Applications on different ports of one host are told apart:** scans and
  targets show the address that was scanned, and opening a target or
  scanning again uses it.
- **The report check flags a severity that contradicts the CVSS score.**
- **An address that does not exist says so** instead of opening the agent,
  and a schedule for an address out of scope is refused when it is made.
- **Scans report what they did not test.** A scan that runs out of its
  request budget, or is stopped because testing was turned off, says so
  instead of reading as complete, and a comparison with such a scan does not
  call missing findings fixed ([Scans](../guides/scans.md)).
- **One finding, one place.** A signature that matches in several places
  makes a finding for each, holding only its own evidence, and placeholders
  in signatures are always filled in.
- **An excluded path is excluded everywhere.** The proxy with strict scope
  on, the history, imports and access tests follow path rules, not only host
  rules ([Scope](../guides/workspace.md)).
- **Browse while a scan runs.** Heavy scans no longer make the history drop
  requests or the interface show errors.
- **The assistant asks less.** Opening or editing a Repeater tab and drafting
  an attack no longer wait for approval; sending still does. A new chat
  starts with your connected model, not with the last MCP client.
- **History search covers the query string**, and `%` and `_` are ordinary
  characters in searches.
- **The browser's own background calls stay out of the history.**
- **Agent tokens are refused on the REST API.** It acts for you, so agents
  use `/mcp` and the Bridge only.
- **A CVSS score has to be a number from 0.0 to 10.0.**
- **Vaults are gone; there is one workspace.** Nothing to create, choose or
  name: everything you capture, find and write lives in the one workspace,
  and its scope starts empty and off. The REST paths lose their
  `/vaults/{id}` prefix, MCP tools lose `vault_id`, and the `vault_*` tools
  became `workspace_get` and `workspace_update`, so update scripts and
  agents that name a vault. Payloads and skills are one library each, and a
  token with the `payloads` grant now reaches all of it. An update keeps the
  data of an installation with one vault and stops, changing nothing, when
  it finds more than one ([Workspace](../guides/workspace.md)).
- **A Full scan tests ideas of its own.** After the signatures, it writes down
  what could be wrong with this application and why, tests it, and records
  only what it can repeat. The Research tab shows the reasoning and takes
  your word on what comes next. It needs a connected model
  ([Scan research](../guides/scan-research.md)).
- **Watch a scan work.** A live view shows what it is doing and why, the
  site as a growing tree and map, and every request as it goes out
  ([Scans](../guides/scans.md#watch-it-work)).
- **Run a scan unattended.** Turn it on and the research approves its own
  data-changing test requests, so a scan finishes while you are away; scope
  and the engagement rules still apply ([Research](../guides/scan-research.md#your-say-in-it)).
- **New scan has Full, Standard and Quick**, more room, and a field of its
  own for extra headers. Only Full uses a model ([Scans](../guides/scans.md)).
- **Scans follow redirects and record their requests in history** unless you
  turn it off ([Scans](../guides/scans.md)).
- **A scan tells you when access control cannot run.** New scan warns if no
  account is saved, with a link to add one, and a finished scan names why
  the stage was left out ([Scans](../guides/scans.md)).
- **Scanner findings read like findings.** The title names the weakness and
  the place, and each one says what it means, how to fix it, which input is
  affected and what proved it ([Findings](../guides/findings.md)).
- **History search understands more**: `status:4xx`, `method:POST`, `host:`,
  `path:`, `port:`, or just `host:8443/path`
  ([History](../guides/proxy/history.md)).
- **A model that is briefly unavailable is asked again** before a reply
  fails, and a failed reply has Try again
  ([Model providers](../agents/model-providers.md)).
- Ctrl+B in a text box makes text bold and no longer folds the sidebar too.
- Headers that are not valid UTF-8, IPv6 addresses, malformed addresses and
  very large ids no longer cause a server error.
- **Scan any address straight away.** Choose New scan, paste an address and
  start; the host becomes a target by itself ([Scans](../guides/scans.md)).
- **Scope is a switch, off to begin with.** Turn it on when a client or a
  program gives you limits; then anything outside is refused. Where you
  already had rules it stays on ([Scope](../guides/workspace.md#scope-rules)).
- **Agent team**: agents with a role, a prompt and skills of your choosing
  split a goal, check each other's claims and write the report. Call one
  from any conversation with `@` ([Your agents](../agents/team.md)).
- **An agent can use the browser.** Watch it live, take over when you like,
  and approve anything that submits, buys or deletes
  ([Research browser](../guides/research-browser.md)).
- **Observations**: what your recorded traffic already shows, without
  sending a request ([Observations](../guides/observations.md)).
- **Programs is back as an optional page**: connect HackerOne or Bugcrowd
  and use a program's scope ([Programs](../guides/programs.md)).
- **Targets and New scan sit in the sidebar**, beside Findings.
- **Recon** gathers what is known about a host on one page: DNS and mail
  protection, registration, subdomains, archived addresses, ports,
  technologies, TLS and names open to takeover. It can ask public records
  only, and a scan is one click away ([Recon](../guides/recon.md)).
- **A scan reads as a result.** Its page shows the stages, severity and
  risk, the findings beside the one you are reading, and what changed since
  an earlier scan
  ([Scans](../guides/scans.md)).
- **A finding reads as one column**: what it means, how to fix it, where it
  was found with the requests, and Copy as cURL
  ([Findings](../guides/findings.md)).
- An earlier scan keeps its findings when a later scan finds them again,
  and access control findings come with a fix.
- **Findings, Scans and Targets each have their own page design.** Findings
  are grouped by weakness, Scans is a run history, and a target shows its
  attack surface: every known endpoint by origin. Their second sidebar is
  gone, and a scan or target has its own address.
- Write to the agent while it works: it reads your message at its next step
  ([Model providers](../agents/model-providers.md)).
- Requests linked to a finding stay when history is deleted
  ([History](../guides/proxy/history.md)).
- **Access check** finds broken access control: send chosen requests as
  every account you keep and signed out, and see a matrix of who got the
  owner's data, the rows that matter first. A cell opens both answers in the
  Comparer; one action records a finding with the evidence
  ([Access check](../guides/access-check.md)).
- One workspace: there is no vault to choose or create any more, and no
  menu to switch in the sidebar. The API still knows them
  ([Workspace](../guides/workspace.md)).
- One sidebar for everything: New conversation, Proxy and Findings, the
  other pages behind More, and your conversations on every page.
- A shorter first run: how it looks, what you will test, and the model
  that does the work, then the conversation opens with a few things to
  ask. Without a model, the Agent page connects one on the spot
  ([First run](../getting-started.md#first-run)).
- A calmer Settings: it opens on your models and agents, what most people
  never change is under Advanced, and permissions start from four plain
  choices with the full table folded under them.
- Links in a note open what they point to when clicked.
- A shorter More menu: Targets holds what you added and what Phantom
  discovered (assets), and the Library holds Signatures, Skills and
  Payloads, each as tabs. A discovered host can be added as a target from
  its menu ([Workspace](../guides/workspace.md)).
- Workflows say what they are for: ready-made ones to start from, and
  each reads as when it starts, what it does and what it did
  ([Workflows](../guides/workflows.md)).
- Describe a workflow in your own words and the agent builds it, turned
  off until you turn it on.
- **Ask agent** on a finding and on a proxy request puts a ready task
  into the conversation for you to send.
- Reports are written on one continuous page beside their contents, and
  Notes lists by date with a quieter editor.
- Files opens Markdown as a page, and Back returns to the list
  ([Files](../files/index.md)). Files sent in a conversation appear there.
- Pin any page from More to the sidebar. Folded, the sidebar now keeps the
  logo, your conversations and More
  ([Workspace](../guides/workspace.md)).
- Targets and Scans show what matters first: numbers, findings, and how a
  scan was set up. The Library and Targets lists have one filter button.
- In a narrow window a page's list opens from its name at the top.
- Overview, Assets and the proxy history are redrawn with more room and
  fewer boxes.
- Phantom opens on the agent; the overview moved from `/` to
  `/overview`. A new conversation starts from one question in the middle
  of the page, and an approval waits right over the composer.
- Neutral dark and light themes set in Geist; red is for what needs you.

### Distribution

- **Phantom starts in Docker again.** A shipped signature and a starter payload hold a null character, which PostgreSQL does not store, so the backend stopped at every start. The payload is kept exactly as it is.
- Install with one line, in PowerShell on Windows or a terminal on Linux,
  macOS and WSL, then start it with `phantom` and update it with
  `phantom update` ([Install](../getting-started.md#install)).
- Phantom is local-first and is no longer deployed to a server: the
  server installer (`deploy/`, the `phantom` command) and the published
  container images are gone. Run it with Docker Compose or `run.py` on
  your own machine ([Getting started](../getting-started.md)).

### Proxy

- HTTP/2 inside HTTPS tunnels: when a server speaks HTTP/2 the browser
  does too, and every stream is captured, intercepted and rewritten as
  its own request; native gRPC now passes through. On by default, Proxy
  › Settings › HTTP/2 turns it off
  ([HTTP/2](../guides/proxy/protocols.md#http-2)).
- Match and replace: rules that rewrite the request or status line,
  headers and bodies of traffic passing through the proxy, with a tester
  ([Match and replace](../guides/proxy/match-replace.md)).
- Repeater, replay, Intruder and scans send requests exactly as written:
  `../`, `//` and percent-encoding reach the target unchanged. Relayed
  responses keep the site's own headers and length.
- History shows the port of a host when it is not 80 or 443.
- Create a finding from the last send in Repeater
  ([Repeater](../guides/repeater.md)).
- **Run again…** repeats an Intruder attack with the same request, payloads
  and options ([Intruder](../guides/intruder.md)).
- Intruder **Auto** now also marks path segments that look like an id (a
  number, a UUID, a long hex or token), keyed by the segment before them,
  so `/users/4815/orders` marks `4815` without touching `users` or `v1`
  ([Intruder](../guides/intruder.md)).
- Intruder sends the **Original** request first, the template with its
  base values, and pins it above the results. Each row shows how its
  status, length and time differ from it, and **Most different** sorts by
  the difference. Turn it off in Options
  ([Intruder](../guides/intruder.md#the-original-request)).
- Payload sources read in plain words: **Payload list**, **Typed values**,
  **Numbers** and **Empty**. Choosing a list groups your own lists first,
  then the built-in lists by purpose, and offers the one that fits the
  marked position as a one-click choice ([Intruder](../guides/intruder.md)).

### Payloads

- Payloads ships **built-in starter lists** — ids, traversal, SQLi, XSS,
  SSRF, redirects, command and template injection, headers, usernames,
  passwords and more — read-only and updated with the app. Make a copy to
  edit one, or hide the ones you do not want; your own lists are untouched
  ([Payloads](../guides/payloads.md#built-in-lists)).
- Search within an open list to find a value fast
  ([Payloads](../guides/payloads.md)).

### Scope

- Scope entries accept `host:port`, and the first step accepts a pasted
  link ([Workspace](../guides/workspace.md)).

### Security

- The configuration key can be rotated: old keys keep decrypting while a
  script re-encrypts every stored secret
  ([Configuration key](./config-key.md)).

### Reports

- The printed report is redesigned: a cover with who, when and which
  version, linked contents, the severities at a glance and a clear start
  for each finding. Tables leave out columns that would be empty, and the
  remediation section lists the fixes in the order to make them
  ([Rendering](../guides/reports.md#rendering)).
- New reports start with shorter text that says only what is true of any
  test; the rest is a hint.
- Export a report as a Word document (.docx), masked like every export.
- Writing advice is a hint in the editor and never printed, and empty
  sections are left out of the report.
- Evidence requests are printed with their raw request and response, bodies
  cut to 3,000 characters and secrets masked
  ([Report Studio](../guides/reports.md)).

### Assets

- Find WebSockets: upgrade handshakes on common paths of in-scope web
  services add the WebSockets they expose to the inventory; it is also a
  step of the scheduled re-check.
- Re-check on a schedule: in-scope hosts are checked again every few
  hours with the Discover steps you choose, under the scope and
  engagement rules at each run
  ([Re-check on a schedule](../guides/assets.md#re-check-on-a-schedule)).
- Collect certificates: TLS certificates of in-scope HTTPS services and
  the names they cover join the inventory.
- Probe web services: GET / of in-scope hosts as recorded replays, so
  their technologies join the inventory.
- Scan ports: common TCP ports of in-scope hosts, under the scope and
  engagement rules, with the product their greeting names.
- Find subdomains: common names under in-scope domains, with wildcard
  DNS detected and skipped.
- Resolve names: the vault's in-scope names are resolved through the
  system resolver and their addresses join the inventory.
- Analyze scripts: endpoints named in captured JavaScript join the
  inventory.
- GraphQL introspection: ask an endpoint for its schema (a recorded,
  scope-checked replay) and import it.

### Out-of-band callbacks

- Callback URLs on Phantom's public address catch blind SSRF, XXE and
  injection: signatures use `{{interactsh-url}}`, a built-in blind SSRF
  signature, and Proxy › Callbacks to make URLs by hand
  ([Out-of-band callbacks](../guides/oob.md)).

### Upstream proxy

- Research traffic can go through an HTTP(S) or SOCKS5 upstream proxy,
  with credentials kept encrypted and hosts that go directly
  ([Upstream proxy](../guides/proxy/upstream.md)).

### Proxy CA

- The CA card shows the fingerprint and validity, warns when the CA
  should be replaced, and can regenerate it.

### Scans

- Pause and resume a running scan; it stops before its next request and
  keeps its place.
- Settings › Scans sets the defaults new scans start from; Run again…
  keeps the engines of the scan it repeats.
- A scan or an Intruder attack can sign in as a session account; when
  the site keeps refusing it, the scan stops (the attack pauses) and the
  account is marked expired.

### Interface

- **Vaults are gone; there is one workspace.** Nothing to create, choose or
  name: everything you capture, find and write lives in the one workspace,
  and its scope starts empty and off. The REST paths lose their
  `/vaults/{id}` prefix, MCP tools lose `vault_id`, and the `vault_*` tools
  became `workspace_get` and `workspace_update`, so update scripts and
  agents that name a vault. Payloads and skills are one library each, and a
  token with the `payloads` grant now reaches all of it. An update keeps the
  data of an installation with one vault and stops, changing nothing, when
  it finds more than one ([Workspace](../guides/workspace.md)).
- Works on phones and tablets: below 900 px the vault column and channel
  list open as a drawer from a top bar; below 640 px pages, panels and
  the agent fill the screen.
- On phones the page head scrolls away with the content, request detail
  opens full screen, tables turn into two-line rows and the agent's
  message field holds only what a message needs.

### Licence

- Phantom is now under the MIT License: free for any use, commercial
  included. Contributions no longer need a signed agreement
  ([License](./license.md)).
- From `c1138dd` the core is source-available under PCL-1.0; versions up
  to that commit stay MIT.

### Integrations

- Webhooks with signed deliveries, retries, replay protection and a
  delivery log; Slack, Microsoft Teams and Discord formats; email
  through your SMTP server; Splunk HTTP Event Collector.
- Issue trackers: GitHub, GitLab, Jira, Linear and DefectDojo, plus any
  service through a plugin service adapter. Every ticket is reviewed
  before it is created.
- A regression gate for CI pipelines (`GET /findings/gate`).
- Asset inventory export as a CycloneDX 1.6 BOM.

### Plugins

- SDK 1: report formats, importers, body views and service adapters,
  each behind a permission you grant, run in a separate process with the
  standard library only.
- Signed packages from publishers you trust, an option to require
  signatures, and updates only from the same publisher.
- Catalogs you add by address, with licence, source, security contact
  and trust marks; installs are checked against the published SHA-256.

### Findings and reports

- A SARIF export takes a `baseline_scan_id`, marking each result new or unchanged against that earlier scan, so a CI pipeline fails only on genuinely new findings.
- A SARIF export now carries a stable fingerprint per finding (`partialFingerprints`), so a CI pipeline can compare a run against a baseline and fail only on genuinely new findings; tools like GitHub code scanning use it to track a finding across runs.
- A target's page checks the software versions seen there against NVD and records the known vulnerabilities as suspected findings.
- **Run again offers the menu a scan left closed**, switched on and with a page limit that has room for its pages, instead of missing the same pages again.
- **The crawler can open the pages behind a menu.** With **Open the pages of menus** on, it posts the choices of a form that only picks a page and reads the pages they lead to. It is on in the new-scan form and off in the API; a menu it left alone is named in the scan's log.
- **A redirect may not change port.** When a scan follows redirects, a hop must keep the port it started on (a default-port upgrade between 80 and 443 aside), so an open redirect cannot bounce the scan to another service on an in-scope host.
- **The source code check follows Java.** It reports request data — a `@RequestParam`, `@PathVariable` or `@RequestBody` parameter, or a `request.getParameter`/`getHeader` call — reaching a query, a shell command, a file, a redirect, the response writer, a script engine or an outgoing request.
- **The source code check follows JavaScript and TypeScript.** It reports DOM-based cross-site scripting and open redirect from the address, referrer, cookies or storage, and request data (`req.query`, `req.body`, …) that reaches a shell command, `eval`, a file, a query or the response.
- **The crawler reads built JavaScript bundles.** It follows a bundle's chunks, puts back together addresses a script builds from pieces, records a data-changing call with its fields without sending it, and notes the files a script links.
- **Pull requests fail only on what they add.** `phantom_ci.py --new-only` judges new and returned findings without recording them, and `--source` checks the code of a folder.
- **PHP in the source code check.** Import › Code follows request data through PHP code to SQL, shell commands, `eval`, `unserialize`, `include`, files, outgoing requests, redirects and the page.
- **Check a project's source code.** Import › Code takes a zip and finds secrets left in the files, libraries with known vulnerabilities and, in Python, request data that reaches SQL, a shell, a file path, an outgoing request or a redirect. The code stays on your computer.
- **Stop a build on exploited vulnerabilities.** `--fail-on-exploited` fails the pipeline check when an open finding or library has a CVE from CISA's exploited list.
- **Check a project's libraries for known vulnerabilities.** Import › Code reads npm, Composer, Poetry, uv, Cargo and pinned pip files and records each affected package with its advisories and fixed versions.
- **One command for pipelines.** `ci/phantom_ci.py` sends scanner results and fails the build when open findings break the policy ([Pipelines](../guides/ci.md)).
- **See which CVEs are new.** An update of the CVE library also reads what NVD published in the last 30 days. `GET /cves/recent` and `cve_recent` count them and list the latest, those of a technology in your inventory first. The update now takes a few minutes.
- **A CVE library that works offline.** Settings › CVE library keeps CISA's exploited vulnerabilities and every EPSS score on this machine, searchable by CVE, vendor or product. A finding's CVE data falls back to it without a connection.
- **Results of code scanners import properly.** A SARIF file from CodeQL, Semgrep or another static analyser keeps the file and line, the severity of its rule, the snippet and the data flow. These findings start as tentative, and suppressed results stay out.
- CVSS v3.1 and v4.0, CVE enrichment (NVD, EPSS, CISA KEV), OWASP Top
  10:2021 and PCI DSS 6.2.4 references from the CWE.
- Remediation due dates by severity, overdue findings and risk
  acceptance; an executive summary per vault.
- Duplicate detection with merge and split, assignment, change history,
  suspected and reopened states.
- Evidence: linked requests with captions, provenance and integrity
  hashes, attached files, and a downloadable evidence bundle.
- Import and export as JSON, CSV and SARIF; Nuclei and ZAP import.
- Report section revisions, approval history and platform report drafts.

### Agents and AI

- Agent identity with MCP tokens and per-vault grants, the Agent Bridge,
  model providers with controlled function calling, and Claude Code and
  Codex setup.
- Human approval before an agent starts a scan or an Intruder attack;
  captured content is marked as untrusted data.
- Cited evidence checked against the vault, task plans, and research
  tasks for triage, explanation, drafting and summaries.
- Skills, the Agent page and panel.

### Research

- Asset Intelligence: inventory, graph with saved views, imports
  (OpenAPI, GraphQL, DNS, Nmap), passive providers, ownership and
  change history.
- Programs: HackerOne and Bugcrowd accounts, scope snapshots and inbox,
  private engagements with authorization records.
- History search, filters and sources; collections, payloads, sequencer,
  session labels, test accounts and login recipes; a research browser
  per vault.
- Scans: schedules that recheck authorization, comparison with the last
  run, retention, and a fair queue across vaults.
- Governed workflows with a canvas, triggers, approvals and templates.
- Vault Files with notes as files and redacted copies.

### Security and operations

- Engagement rules with a decision log, an emergency stop, strict scope
  in the proxy, a password for exposed proxy listeners and an access
  token for an exposed workstation.
- A tamper-evident audit trail with seals, verification and export.
- The server installer with PostgreSQL and HTTPS, backup, verify,
  restore, version and rollback; signed images with SBOM and provenance;
  a lock file for backend dependencies.
- Prometheus metrics, W3C trace context on every API request,
  diagnostics, and per-vault data policies with secure deletion.

### Interface

- **Vaults are gone; there is one workspace.** Nothing to create, choose or
  name: everything you capture, find and write lives in the one workspace,
  and its scope starts empty and off. The REST paths lose their
  `/vaults/{id}` prefix, MCP tools lose `vault_id`, and the `vault_*` tools
  became `workspace_get` and `workspace_update`, so update scripts and
  agents that name a vault. Payloads and skills are one library each, and a
  token with the `payloads` grant now reaches all of it. An update keeps the
  data of an installation with one vault and stops, changing nothing, when
  it finds more than one ([Workspace](../guides/workspace.md)).
- Light theme and Russian; onboarding with a sample lab vault.
- Right-click menus on every object row, one shortcut registry, keyboard
  moves for tables and tabs, and an accessibility pass in both themes.

### Fixes worth knowing

- **The executive summary's trend no longer loses the current week on a workstation that runs ahead of UTC.** It compared the server's local date against findings dated in UTC, so for the hours each day the two disagreed about the day, a finding opened moments ago could land a week early in the twelve-week chart. The trend now uses UTC throughout, matching how a finding's date was always read.
- Shutdown no longer waits on stuck background tasks (`72cd246`).
- The proxy negotiates HTTP/1.1 by ALPN, accepts large plain-HTTP
  bodies, and never forwards requests addressed to itself.
- Intruder keeps every result when its writer stops.
- Shortcuts work with non-Latin keyboard layouts.
