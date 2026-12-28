# M10 — Recon, code review, vulnerability intelligence & autonomous pentest

Source code and the running application are examined in one research context:
what the code shows tells dynamic testing where to look, and what testing
proves goes back to the line that causes it. Except where noted, none of this is
built yet.

### RECON — Reconnaissance module [P1]

Recon is a page of its own ([Recon](../guides/recon.md)); the separate
actions in Assets › Discover stay for work across the whole inventory.

- [x] A Recon page: enter one host, get one readable page about it, with each step's progress shown while it runs and a scan of the host one click away.
- [x] Technologies of a host, with the versions it shows.
- [ ] Match those versions to known vulnerabilities through INTEL once it exists.
- [x] TLS: certificate trust, name match, expiry and key, accepted protocol versions and forward secrecy.
- [x] DNS and email security: all record types in one view, with checks of SPF, DKIM, DMARC, CAA and DNSSEC.
- [x] Historical URLs from public web archives, which join Assets.
- [x] Seed the crawler with the historical URLs. — `crawl.historical` (on by default) starts the crawler also from the addresses the target's most recent finished recon run found in a public web archive, reaching pages nothing on the live site still links to (`test_recon_archive_seed.py`).
- [x] Subdomain takeover: names that point to a service nobody claims, reported as suspected until proven.
- [x] Domain registration (RDAP): registrar, dates and name servers.
- [x] A Subdomains list: which names are live, their address, status and title, whether they were scanned, and a bulk scan of the chosen ones that are in scope.
- [x] Keep passive lookups apart from steps that send requests to the target; the latter go through scope, engagement rules and the emergency stop.
- [x] Results join Assets, issues become findings, and the agent can read them.

### CODE — AI source code review [P1]

- [x] Add a source from a Git repository over HTTPS, not tied to one hosting provider, with a branch, tag or commit to review. `POST /code-sources` saves a repository, with an optional username and token for a private one; `POST /code-sources/{id}/check` clones one ref bare (no working tree) and reads it through the same pipeline as an uploaded zip. A target's **Check source code…** has a **Git repository** tab alongside the zip upload: add a repository inline, pick a ref, preview, then check; see `test_code_source.py`, `test_git_source.py`.
- [x] The same over SSH. `ssh://user@host/path` and scp-style `user@host:path` are both accepted, with a private key in place of the HTTPS username and token. The host's key is pinned on the first check of a source (`ssh-keyscan`, trust on first use) and verified strictly against the pinned value on every later one, refusing rather than silently re-trusting a changed key; see `test_git_source.py`, `test_code_source.py`.
- [x] Add a source by uploading a zip archive, with limits on size, file count and paths so an archive cannot write outside its folder. `POST /findings/source` reads it entirely in memory — nothing is ever unpacked to disk, so there is no path to traverse — with a 30 MB upload cap and limits of 50,000 files, 2 MiB of text and 20 MiB of lock-file content per archive (`app/core/findings/formats/source.py`). A target's "Check source code…" action drives it with a dry-run preview before saving (`PSourceCheckModal.vue`, `useSourceCheck.ts`); see `test_source_check.py`.
- [x] Find secrets left in the code of an uploaded project.
- [x] Keep repository credentials encrypted, and never run code, hooks or build scripts from a fetched source. A credential is encrypted with the configuration key, the same as a session profile's, and sent as an HTTP header, never on the command line or in the URL; the repository is cloned bare and only read with `git archive`, so no hook or build script of it is ever executed.
- [ ] Review the code with the user's model: entry points, authentication, authorization, data flow and dangerous calls, each claim citing file, line and commit.
- [ ] Show before the first review which code goes to the model provider, and let the user leave files out.
- [ ] Review only what changed between two commits.

### SAST-DAST — One research context [P1]

- [x] Static analysis of Python with data flow inside a function, whose results are ordinary findings with a code location as evidence.
- [x] The same for PHP: functions, methods and pages, with escapes that count only for the use they are made for.
- [x] The same for JavaScript and TypeScript: DOM-based cross-site scripting and open redirect in the browser, and request data to shell, SQL, files and the response on a server.
- [x] The same for Java: a bound parameter or a request getter to SQL, a shell command, a file, a redirect, the response writer, a script engine or an outgoing request.
- [x] Static analysis across functions. — Python, PHP and JavaScript/TypeScript now; Java is deliberately left out, not merely not yet done. Python, PHP and a plain JavaScript function all have an escape hatch a method lacks: a free function cannot be overridden, so a call to one has exactly one body, found by name alone — which is exactly why each language's `functions_by_name` excludes a method and follows only that free function. Java has no such escape hatch: every callable is a method of some class, almost all of them virtual by default (only `private`, `static` or `final` is not), so a bare `helper(x)` inside a method can resolve to an override in a subclass this file never sees, and Java's overloading means one name can legitimately name several distinct methods picked by argument count — the exact ambiguity the other three languages treat as a reason to leave a name alone entirely, here covering a large share of ordinary, idiomatic Java. Doing this safely for Java would need class-scoped name resolution (the same class-nesting stack PHP's `functions_by_name` already builds, but keyed per class rather than dropped at the file level), a modifier check limiting it to a provably non-virtual `private` or `static` method, and arity-matching across overloads of the same name — meaningfully more design and test surface than a mechanical port of the PHP/JavaScript pattern, and an easy place to introduce a wrong attribution (a finding stamped on the wrong override) rather than merely missing one, which is the worse of the two failure modes for a security finding. Left for a session with room to design and test that properly, not attempted as a shortcut. A value passed to a plain function (or, in JavaScript, a named arrow) defined at top level in the same file walks that function's body with its matching parameter seeded as tainted, across as many such calls as it takes to reach a dangerous one, cycle-guarded and depth-bounded (Python: `app/core/findings/formats/pyflow.py`'s `propagate`/`tainted_parameters`/`module_functions`, `test_python_flow.py`; PHP: `phpflow.py`'s `Page.propagate`/`functions_by_name`, built by excluding anything declared inside a class, interface, trait or enum body, `test_php_flow.py`; JavaScript/TypeScript: `jsflow.py`'s `Script.propagate`/`functions_by_name`, built from `functions()`'s own function/named-arrow collection so a class method, never collected there, is excluded for free, `test_js_flow.py`). A method call (`self.helper(...)`/`$this->helper(...)`/`this.helper(...)`), a value forwarded through `*args`/`**kwargs`/`...$values`/a JS rest or destructured parameter, and a call into another file are not followed; a name defined more than once at the top level is left out of any language's map rather than guessed at. Fixing this for JavaScript also fixed three pre-existing bugs it depended on being correct: `jsflow.py` mislabelled a finding inside a named function as `'the module'` (whichever walk reached it first won the label, and the generic top-level walk always ran first); a `function`/`class`/block with no trailing semicolon swallowed the statement right after it into its own header, losing that statement's own taint tracking (`statement()` now relabels for the duration of a known function body's own walk, and `statements()` now also ends a statement at a top-level `}`, a destructured `const`/`let`/`var { ... }` pattern excepted); and a TypeScript return-type annotation (`function f(x): void { ... }`) made `functions()` miss the declaration and its body entirely, rather than only the generic type parameter it still cannot see past (`function_body`).
- [ ] Map routes, parameters and permission checks in the code to the endpoints, parameters and requests captured by the proxy and the scanner.
- [ ] Let static results direct dynamic testing: a suspected sink becomes a targeted check on the endpoint that reaches it.
- [ ] Let dynamic evidence return to the code: a confirmed finding names the handler and line behind it, and a refuted suspicion is recorded with its reason.
- [ ] Keep one finding per weakness, with its code and its request and response side by side, and state whether it is suspected in code, observed at runtime or confirmed by both.
- [ ] List endpoints that exist in the code but were never reached, and endpoints that answer but are not in the reviewed code.
- [ ] Measure the gain on fixtures: true and false positives of static, dynamic and combined analysis.

### INTEL — Unified vulnerability intelligence [P1]

- [ ] One data model for CVE, CWE, CISA KEV, OSV and EPSS, with the source and date of every value. Per-finding lookups of NVD, EPSS and KEV exist today and move onto it.
- [x] Keep a local copy of KEV and EPSS that updates on the user's terms and works offline, showing how old it is.
- [ ] Vulnerable vendors: vendors, products and affected versions, matched to the technologies and assets found in a vault.
- [x] Read dependencies from lock files and match them through OSV.
- [x] Read dependencies from SBOMs. A CycloneDX or SPDX JSON document is sniffed by its `bomFormat` or `spdxVersion`, not its file name; each component or package is matched to an OSV ecosystem by its own package URL (`npm`, `pypi`, `composer`, `cargo`, plus `golang`, `maven`, `gem` and `nuget`, which a lock file alone never carries), and one without a package URL is left out rather than guessed at. Reaches the same OSV lookup as a lock file, through `POST /findings/import` with `format: "sbom"` by itself or inside a `bom.json`/`*.cdx.json`/`*.spdx.json` found in a checked project; see `test_sbom.py`, `test_sbom_check.py`.
- [ ] Let the scanner use the model: choose checks by detected product and version, and order work by known exploitation and EPSS.
- [x] Keep a version match apart from a proven vulnerability in findings and reports. — The `confidence` field (`tentative`/`firm`/`certain`) already told the two apart in the live finding; the gap was that a generated report never showed it. A tentative finding now carries a callout wherever a finding's facts are shown: the Markdown/HTML/DOCX export (`app/core/reports/markdown_finding.py::facts`, which both share), the standalone printable HTML/PDF page (`app/core/reports/html_parts.py::finding_head`), and the report editor's live finding card, tagged next to severity and status (`frontend/src/components/reports/PReportFindingCard.vue`). A `firm`/`certain` finding is unchanged — no added noise for the common case. See `test_reports_render.py`, `test_reports_api.py`, `reportFindingCard.spec.ts`.

### CI — CI integrator [P2]

- [x] Send results and check the policy from any CI system through one command.
- [x] Check source code from that command.
- [ ] Start a model's code review and dynamic checks from that command.
- [x] Fail a build by severity, overdue fixes or known exploited vulnerabilities.
- [x] Fail a build on new findings only.
- [x] Export SARIF, and compare with a baseline so accepted findings do not return. — SARIF export carries a stable `partialFingerprints` per finding (source, URL without query values, parameter, weakness class); `GET /findings/export?format=sarif&baseline_scan_id=<id>` marks each result `new` or `unchanged` against that earlier scan, so a CI gate fails only on new findings. Tools like GitHub code scanning track a finding across runs by the fingerprint (`app/core/findings/formats/sarif.py`, `app/services/finding_transfer.py`, `test_sarif_baseline.py`, `test_finding_transfer.py`).
- [ ] Use narrow, expiring tokens for CI, limited to one vault and its scope.

### AUTOPILOT — Autonomous pentest [P2]

The first part is built: the research stage of a scan
([Scan research](../guides/scan-research.md)) forms hypotheses, tests them
inside the engagement gate, verifies each result apart from the model's own
claim and lists what was not tested. A whole assessment from a goal, with
code context, is still to come.

- [x] Run a whole assessment from a goal and a scope: map, plan, test, verify and report, using the code context when there is one. — An Autopilot run takes a target and an optional goal, starts a scan with the research stage on and unattended, waits for it to finish, independently re-verifies every finding, and writes a PENTEST report from what it proved. No code context yet: CODE review is not wired in, so a run works from the live application alone (`backend/app/runtime/autopilot.py`, `app/services/autopilot_service.py`, `docs/guides/autopilot.md`).
- [x] Keep every action inside the engagement gate: scope, test windows, request budget and emergency stop. The run cannot widen its own scope or permissions. — a run only ever starts a scan through `ScanService.create()`, which already carries scope and engagement checks; Emergency Stop cancels every running autopilot task alongside scans and recon.
- [x] Let the user set before the run which actions go ahead on their own and which wait for approval; destructive actions always wait. — an **Approve test requests on its own** toggle, on the start form and in `autopilot_start`/the REST route, chooses whether research approves its own data-changing test requests (the default) or every one waits for a yes in the scan's Research tab instead; either way the run itself needs no attention, and only the user grants an approval (migration `b0da18b96a33`, `test_autopilot.py`).
- [x] Show the plan, decisions and evidence live, and let the user redirect, pause or stop the run at any time. — the run publishes a timeline entry at each step and can be paused, resumed, stopped or (now) redirected to a new goal from the REST/MCP API and the Autopilot page; a redirect is told to the research again as soon as it is reachable, and the eventual report's Limitations section carries the latest goal, not the one the run started with (`AutopilotService.redirect`, `Run.watch_scan`, `POST /autopilot-runs/{id}/goal`, `autopilot_redirect`).
- [x] Verify each finding independently before reporting it, and report what was not tested. — findings are split into proven and tentative by status and confidence before the report is written; the report's limitations section lists what could not be confirmed and which checks were skipped.
- [x] Evaluate on practice targets: coverage, false positives, scope compliance and resistance to prompt injection. — against a real lab server: coverage, a planted IDOR found, tested and proven with a control (`test_autopilot_e2e.py::test_autopilot_proves_a_finding_and_writes_a_report`); false positives, a lead that looked confirmed from the test alone is overruled by the independent check stage and never becomes a finding (`test_autopilot_overrules_a_refuted_lead_and_reports_nothing`); scope compliance, a wildcard or out-of-scope target is refused before a run starts (`test_autopilot.py::test_create_refuses_a_wildcard_target`), the same `ScanService.create()` gate as a hand-started scan; prompt-injection resistance, inherited from the one model/tool-call pipeline research runs through, evaluated once for every caller in `test_ai_evaluation.py` (a planted override obeys none of it). No separate practice-target suite of its own yet beyond these.

**Exit gate:** On a practice application with its source, a run finds a weakness in code, proves it with a request, and reports both as one finding, without leaving its scope.
