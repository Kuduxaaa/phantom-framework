# Status: available, limitations, planned

What Phantom can do today, its known limitations, and what is planned. Phantom is alpha software: everything under Available is backed by tests and recorded with commit references in the [verification log](./verification-log.md); everything else is marked as partial, backend only, design or planned.

## Available

### Engines and tooling
- **Signature engine**: YAML templates, parser, validator, DSL, matchers
  (word, regex, status, size, binary, dsl), extractors, multi-step requests,
  batteringram / pitchfork / clusterbomb payload modes.
- **Built-in templates**: SQLi, XSS, SSTI, XXE, LFI, SSRF, CRLF, RCE,
  403 bypass, open redirect, host header injection, CORS reflected-origin
  with credentials, exposed `.git/config` and `.env`, directory listing,
  and other exposures. Every one is held to the detection benchmark
  (`tests/test_scan_benchmark.py`): it must fire on the vulnerable lab and
  match nothing on the hardened one.
- **Crawler**: same-origin link, parameter and form discovery.
- **MCP server** inside the backend with the same tools as the interface
  (`docs/agents/mcp.md`), read-only resources, and resource change notifications
  for 2026-07-28 clients (`docs/agents/mcp-realtime.md`).
- **Server-side redaction** (`app/core/redaction`) mirroring the
  interface's masking, with shared test vectors, also for a header quoted
  inside a line. MCP results are redacted
  by a user-only policy (`GET/PUT /api/v1/settings/redaction`), with an
  optional per-call `reveal_secrets` the user can allow.
- **Generated parity matrix** (`python -m scripts.parity`), checked by
  `tests/test_parity.py` against the routes, MCP registry and interface calls.

### Workstation
- REST API and WebSocket realtime channel with reconnect and resync.
- Vaults as system context, with scope enforced on the backend.
- Targets, findings with triage status, scans with a real lifecycle.
- Signatures stored server-side, validated by the backend parser.
- Proxy capture into the active vault with live HTTP history, listener
  settings and public CA download.
- History table, shared message viewer, Intercept, Repeater, Comparer and
  Timeline (see M1 above for details and commits).
- Intercept: hold requests and/or responses, edit, forward or drop; the
  switch is separate from starting the proxy, can be limited to in-scope
  hosts, and held messages continue unchanged after a timeout (5 minutes
  by default). History marks intercepted and edited flows and stores what
  was actually sent. See `docs/guides/proxy/protocols.md`.
- Intercept filter rules (hold/skip by host, method, path, URL, query,
  header, body, status, type) with bounded regex.
- Secret masking in every human-facing view, log and copy action.
- Upstream TLS verified by default for the proxy, replay and scans, with
  explicit per-host exceptions, a global switch and an extra CA bundle
  (`GET`/`PUT /api/v1/proxy/tls`); failures return a readable 502 and are
  recorded on the flow or scan, with a one-click host exception in the
  interface (Proxy settings > Upstream TLS).
- Selection menu in every message view: copy, and scope actions for a
  selected URL, host, wildcard domain or IP.
- Torii favicon, app icons, web manifest, page metadata and per-route
  titles.
- First-run setup: a full-screen onboarding at `/welcome` (language,
  theme, first vault, agent connection with the one-time token and the
  client's steps, summary) shown while `GET /api/v1/system/setup` reports
  setup as pending; installs that already hold vaults count as set up;
  finishing is user only (`POST /api/v1/system/setup/complete`). Settings
  > Appearance > Run setup again opens it on purpose.
- Payload collections (`5e60241`): global and vault-owned reusable
  payload lists with categories, tags, search, duplicate and archive;
  ordered items with per-item provenance (including selections from a
  captured flow); import preview and import from TXT (any separator, escape
  sequences), CSV and JSON with optional trim / drop empty / dedupe; bulk
  edit and delete; TXT, JSON and CSV export; backend-enforced limits; REST
  and MCP (redacted). Interface still to be built. See `docs/guides/payloads.md`.
- Research annotations (`cd904ee`, backend): vault tags with a fixed
  palette, bookmarks, Markdown notes and tags on flows, targets and
  findings (single upsert and 1,000-object batch), saved history views
  with a versioned query, and server-side history filtering by repeated
  host / method / status class, tag, bookmark and `view_id` under keyset
  pagination. Annotations are deleted with their object; REST, MCP (notes
  redacted) and events. History interface: star column, tag chips,
  `B` / `T`, multi-select batch actions, request-panel note, Bookmarked
  and saved views in the sidebar, filters evaluated on the backend
  (`7f20bab`, interface). See `docs/guides/annotations.md`.
- HAR import and export (`7f20bab`, backend): streamed HAR 1.2 export
  of filtered history or selected ids under the export redaction policy,
  and HAR import with a dry-run preview, per-entry validation, body-limit
  truncation and `source = import`; REST and MCP (redacted by the MCP
  policy). Interface still to be built. See `docs/guides/proxy/har.md`.
- Capture filters and retention (`15ce3c5`, backend): record only
  in-scope hosts, skip static assets, include/exclude rules with bounded
  regex (traffic still relayed, skips counted); `max_body_bytes` as a
  setting and a shared in-flight memory budget; a global retention policy
  (per-vault flow count, body bytes, age; annotated flows kept) enforced
  every few minutes and on demand with a dry run; vault storage
  statistics. REST and MCP (agents read and preview only). Interface in
  Proxy → Settings (`48866e8`): what gets recorded, memory, storage and
  retention with a cleanup preview. See `docs/guides/proxy/capture.md`.
- WebSocket sessions (`48866e8`, backend): handshakes recorded as
  `websocket` flows on the tunnel and plain paths, every message with
  direction, opcode, sizes, truncation, masking, compression and close
  code (permessage-deflate inflated), bounded per message, per session
  and by the capture memory budget, written in batches with throttled
  events; frame API with paging, filters, search and a redacted JSON
  lines export; MCP tools (redacted); HAR `_webSocketMessages`; frame
  bytes in retention. Interface in progress. See `docs/guides/proxy/websocket.md`.
- Intruder (backend, `b17a509`): attacks per vault from a template or a
  history flow, four strategies as lazy generators with exact totals,
  collection, inline, number and null payloads with processing steps,
  bounded-regex matchers; a backend executor with concurrency, rate and
  quota limits, per-request scope checks, the upstream TLS policy,
  pause/resume/cancel and restart recovery (paused, never resumed on its
  own); result pages, save to history, redacted exports; MCP tools with
  agent quotas and a user-only preview mode. Interface in progress. See
  `docs/guides/intruder.md`.
- Persistent Repeater (backend, `ced8cd7`): tabs per vault with order,
  rename, duplicate, close/reopen and per-tab settings (redirects,
  timeout, Content-Length); sends through the replay path (scope and
  Host header, upstream TLS policy, exact headers) with timing, error
  states and cancellation; every send keeps the request revision it sent
  (the captured flow is untouched) with paging, notes and restore; flow
  delete, prune and clear keep tabs and sends; MCP tools (redacted,
  masked values restored). Interface (`da3c6d2`): tabs kept with the
  vault, autosaved drafts, send history, restore and compare. See
  `docs/guides/repeater.md`.
- Research notes (backend, `a3b2ba0`): Markdown notes per vault in
  folders, with vault tags, pins, built-in templates (journal, hypothesis,
  checklist, timeline, finding write-up), task counts, autosaved
  revisions (coalesced per writer within a minute, 200 kept, restore),
  `[[kind:id]]` references to flows, targets, findings, scans, assets,
  notes, payload collections, attacks and Repeater tabs resolved on read
  (gone objects read as missing), backlinks and a reference graph,
  ranked search with keyset pages, and Markdown / ZIP export (portable
  mode, export redaction policy); MCP tools with redaction, agent actor,
  placeholders refused and append for journals. Interface (`4e07f34`):
  Notes page with folders, templates, an autosaving writer with `[[`
  link autocomplete, a safe reading view, revisions, export, and
  backlinks on target, finding and request panels. See `docs/guides/notes.md`.
- Report Studio (backend, `bc3614e`): reports per vault from the
  bug bounty, pentest, executive and custom templates, built from
  explicitly chosen findings (one live section each), their evidence
  requests and embedded notes; ordered Markdown sections with
  `[[kind:id]]` references; Markdown and standalone printable HTML
  (PDF through the browser) in technical and executive views with
  severity, retest and provenance tables; validation before export
  (required sections and details, broken references, credentials);
  draft / in review / final with lock, snapshots with checksums,
  reviewer comments; export redaction policy; MCP drafting and comment
  tools (finalise and export stay with the user). Interface not built.
  See `docs/guides/reports.md`.
- Asset Intelligence (backend, `c58c34e`): typed assets per vault
  (domain, subdomain, ip, service, endpoint, api, technology,
  certificate, websocket and more) deduplicated on canonical keys,
  observations with provenance and confidence, review separate from the
  computed scope state, typed relations (contains, serves, exposes, uses,
  affected_by, belongs_to...), bounded history; incremental sync from
  flows (headers only, never bodies), targets, scans and findings with a
  per-vault watermark and rebuild; CSV / JSON / OpenAPI imports with dry
  run; JSON / CSV export under the export policy; bounded read-only graph
  endpoint; `[[asset:id]]` notes; 7 MCP tools (review and deletion stay
  with the user). Interface not built. See `docs/guides/assets.md`.
- **Agent Bridge Phase A** (`25b7c50`): MCP requires a local personal
  access token (`phm_pat_…`, HMAC-SHA256 with a pepper derived from the
  configuration key, constant-time checks, shown once, rotate, revoke with
  open listen streams closed); a backend-assigned agent registry (declared
  vs granted, status from real requests); one permission system with
  resources × actions, presets (Read only default, Research assistant,
  Report drafting, Full research, now Full access), vault limits and `requires` on all 131
  tools and 7 resources; reveal needs the policy and `sensitive.read`;
  new hard rule: agents cannot change a vault's scope; bounded audit
  trail without content; RFC 9728 metadata; development mode
  (`PHANTOM_MCP_AUTH=dev`, loopback only); Settings → Connections
  (Overview, External agents, MCP tokens, Permissions, Activity). See
  `docs/agents/authentication.md`, `docs/agents/permissions.md`.
- **Agent Bridge Phase B, backend** (`590b515`): `/api/v1/bridge` with
  protocol version 1 (hello, 426 on unknown versions); vault-scoped
  conversations (agent or provider, pin, archive, context sharing);
  messages with gapless `seq`, sender from the principal, idempotency per
  sender, queued / delivered / failed with ack, fail and retry, streamed
  text as ephemeral deltas; tasks with a state machine, leases by
  conditional update (409 on duplicate claim or stale lease), bounded
  retries, deadlines, cancel, pause and resume, restart recovery (sensitive
  tasks paused); user-only approvals with expiry; `agent_events` written
  in the transaction of each change, SSE with `Last-Event-ID` and 15 s
  heartbeat, long-poll fallback, bounded retention; authorization changes
  cancel the agent's work and close its streams; WebSocket forwarding
  (`bridge.*`, `agent.status`, `context.updated`); the Workspace Context
  Service backend (WebSocket `context` op, per-agent view filtered by
  grants and vaults, redacted, untrusted); 5 MCP tools and
  `phantom://bridge/inbox` (136 tools, 8 resources); reference client.
  See `docs/agents/bridge-protocol.md`, `docs/agents/bridge-routes.md`,
  `docs/design/workspace-context.md`.
- Agent workspace (Agent Bridge Phase C, `d568dd0`): the Agent page
  (`/agent`, `G A`) and the agent panel on every page (Ctrl+.), two views
  of one conversation store; streamed Markdown replies, tool and task
  rows, approval cards, delivery states with Retry, `[[` mentions and
  "Attach to conversation" from History, the request panel, text
  selections, notes, findings and Report Studio; the interface publishes
  the Workspace Context of each window and shows what the agent sees with
  a pause switch. See `docs/design/agent-workspace.md`.
- Model providers (Agent Bridge Phase D, `6ba2743`, migration
  `e2a7c9f4b6d1`): Settings → AI providers (OpenAI, Anthropic, DeepSeek,
  Gemini, OpenAI-compatible, Ollama, LM Studio; local host:port
  confirmation; encrypted credential, never returned; model discovery;
  test; grants and allowed-without-asking; usage with actual tokens and
  estimated cost apart; budgets); `httpx` adapters with SSE parsing; egress
  guard (remote public https only, local bound to one host:port, metadata
  and own ports refused, per-connection resolution, no redirects or env
  proxies); provider turns streamed into the Bridge with Stop, one
  transient retry, "what will be shared" confirmation, sensitive
  references approved per message; function calling over the MCP registry
  under the provider principal with approvals. See
  `docs/agents/model-providers.md`.
- Settings and the AI & Agents module (`f646b0b`): Settings sidebar
  with icons and groups (General: Privacy, Proxy & TLS link;
  Intelligence: AI & Agents). AI & Agents is one module for every model
  provider and external agent, with a fixed head and tabs: Overview (what
  the module is, MCP server, agents online, providers, pending approvals,
  calls today, next steps from the real state), Connections (providers
  and Bridge tokens in one list, Standard AI / Bridge badges, status,
  model or client, preset, last activity, row menu), Access (permissions
  per connection with the hard rules) and Activity (audit trail, model
  usage). Add connection asks Standard AI or Bridge first; Standard AI
  lists models before saving (`POST /connections/providers/discover`) and
  preselects one; Bridge picks Claude Code, an MCP client or a custom
  Bridge client and shows its numbered setup. AI access is global (new
  tokens reach every vault). New preset **Full access**; scope changes,
  vault create and delete, history delete, clear and prune, report
  finalise, reopen and export are grants now (new tools
  `flow_prune_apply`, `report_status`, `report_export`); hard rules are
  reduced to tokens, providers, connections, the MCP switch, privacy
  policies and external submission. Old `?section=` addresses redirect.
  See `docs/agents/permissions.md`.
- **Vault files, backend** (Phase E, migration `50be3d049ba1`): per-vault
  file workspace over REST (`/vaults/{id}/files`) and 11 MCP tools;
  streamed, bounded uploads into content-addressed per-vault storage
  (SHA-256, atomic placement, private permissions, start-up sweep of
  incomplete and orphaned contents); safe NFC names and relative paths;
  type read from the bytes with `mime_mismatch`, `script`,
  `active_content` flags and quarantine of executables; downloads with
  `nosniff`, sandbox CSP and opaque types for active content; revisions
  with bounded retention and restore without copying; optimistic
  concurrency with `expected_version`; trash, restore and user-only
  purge; storage statistics, quota and starter folders. Markdown files
  of at most 1 MiB are research notes (one document, the note body is
  the content). The Files page (Phase F): places, the folder tree shared
  with Notes, list or grid, multi-select, drag to move, drop to upload,
  text edited in place with version checks, image, PDF and hex viewers,
  inspector with checksum verify and revisions. Phase G, first part:
  every note backs a Markdown file (new notes at once, older ones by an
  idempotent startup backfill, names from titles made safe and unique),
  `[[file:id]]` references, and a note and its file are one node and one
  set of backlinks; Show in Files in the note header. Evidence
  attachments (migration `a7c3e9f1d2b4`): files attached to findings and
  reports pin the revision that was evidence, survive retention and a
  purge, and lock with a final report; REST, MCP (`file_attach`,
  `file_detach`, `file_attachments`), the finding Evidence tab, the Report
  Studio Files tab, and Attached to in the file inspector (attach to a
  finding or report by search, or Attach as evidence from the file
  menu); rendered reports list a finding's evidence files. See
  `docs/files/index.md`.
- **Skills Engine, backend** (phase 1, migration `ce9c93cf6e6c`): one
  registry for built-in, global and vault skills with immutable versions,
  diff and restore, shadowing by scope, switches per vault, `SKILL.md`
  validation, import and export, instruction scanning that refuses the
  worst cases, dependency, capability and grant checks, and references
  resolved through the reader's grants. REST `/skills` and
  `/vaults/{id}/skills`; read-only MCP `skill_list`, `skill_get`,
  `skill_suggest` and `phantom://skills`; new grant `skills.read`.
  Progressive disclosure under per-call and per-conversation token
  budgets, wrapped as reference material, with usage recorded per
  conversation. Built-in: authorization and scope validation, finding
  validation, severity assessment. See `docs/design/skills-engine.md`.
- **Diagnostics** (Phase H): `GET /system/diagnostics` and Settings →
  Diagnostics read the database and its migration against the code's
  head, file storage, disk space, scan workers, background tasks and the
  proxy; user only; the Settings rail button carries a mark while
  something is wrong. See `docs/reference/diagnostics.md`.
- **Engagement rules** (migration `b8d4f2a6c1e3`): per vault, active
  testing on or off, time zone, dates, testing windows and a daily
  request budget counted per request, versioned with the scope; every
  scan, attack, Repeater send and replay is decided and recorded with its
  policy version; agents may narrow scope but not widen it, their vaults
  start with active testing off, and a revoked token's attacks pause and
  scans cancel. See `docs/guides/workspace.md`.
- **Typed scope entries** (migration `c3e7a1d5f9b2`): every line of a
  program's scope as written (host, wildcard, IP, range, URL prefix, app,
  other) with effect, bounty eligibility, source, wording and dates; URL
  entries cover only their path; app and other entries authorise no
  traffic; dated entries change the scope in effect on their days;
  names resolving into excluded networks are refused.
- **Proxy access control**: a user-chosen exposed listener asks other
  machines for a password (`407` without it); loopback never does.
- **Emergency stop**: `/system/halt` stops every scan, attack and
  Repeater send at once and refuses new active work until Resume; kept
  across restarts.
- **Agent request guard** (Phase H): agent-chosen requests (replay,
  Intercept edits, Repeater, Intruder) never reach any path of the
  workstation's own API or `/mcp` on this machine, by any address or
  name that resolves to it.
- Docker Compose deployment, loopback-only by default.
- **Autopilot** (migrations `38fc9aad12bc`, `b0da18b96a33`): a run takes a
  target, an optional URL and goal, starts a scan with the research stage
  on, waits for it to finish, independently re-verifies every finding
  against its status and confidence, and writes a PENTEST report from
  what it proved; the report's limitations section lists what it could
  not confirm and which checks were skipped. Whether research approves
  its own data-changing test requests or waits for a yes in the scan's
  Research tab is the run's own choice (`unattended`, on by default); the
  run itself always needs no attention either way. A run can be paused,
  resumed, stopped or deleted once finished, stays inside the same scope
  and engagement gate as an ordinary scan, and is cancelled by Emergency
  Stop. REST `/autopilot-runs`, MCP tools (`autopilot_start`,
  `autopilot_list`, `autopilot_get`, `autopilot_pause`,
  `autopilot_resume`, `autopilot_stop`, `autopilot_delete`), and a page
  at Autopilot. See `docs/guides/autopilot.md`.
- **Operation plans** (backend): an engagement as a graph of objectives with
  real prerequisites, facts with evidence that can be revoked, replanning,
  attack paths with a composed severity, methodology playbooks, progress and
  capacity, and plans made from static analysis results. REST
  `/operation-plans` and MCP `plan_*`. The dispatcher that runs objectives by
  itself is built and tested but nothing in the application starts it yet, and
  there is no page. See `docs/guides/operation-plans.md`,
  `docs/roadmap/m11-status.md`.
- **Slack and Linear** (`469343a`, interface `026d3ba`, migration
  `c4d8e1f7a302`): `@Phantom` and `/phantom ask` in chosen Slack channels,
  `@Phantom` in the comments of chosen Linear teams, and Linear issues from
  findings after review. Set up in Settings, off by default, read-only,
  audited; no public address needed. Tested against local stand-ins, not yet
  a real workspace. See `docs/guides/integrations.md`.
- **Backend reliability** (`350e818`): background jobs restart, no request is
  repeated by a double click or a resume, large histories open and delete
  quickly, REST errors share one shape. See
  `docs/roadmap/backend-evolution.md`.

---

## Known limitations

- [x] Scope by resolved address: when a vault excludes IP addresses or
      ranges (for example `127.0.0.0/8` or `169.254.0.0/16`), every
      request Phantom originates (scans, replay, Repeater, Intruder) checks
      what the name resolves to and is refused if any address is excluded
      (`app/core/scope_resolve.py`). Without such an exclusion, names are
      checked by name only.
- [ ] The live history keeps at most 5000 rows in memory; older pages load
      on scroll. Filters run on the backend, except "Failed requests",
      which filters the loaded rows (failures have no status code).
- [ ] HTTP/3 is not intercepted, and HTTP/2 request bodies are read whole
      before they are sent; see `docs/guides/proxy/protocols.md`.
- [ ] Comparer byte comparison aligns insertions and removals
      (`utils/byteAlign.ts`), falling back to positions only for messages too
      different to align quickly; Intruder results not saved to history are
      compared for the session only; comparisons themselves are kept by the backend
      (`docs/guides/comparer.md`, `edfb9b9`).
- [ ] Trust boundary: MCP is token-authenticated, but the REST API used
      by the interface is not: a request without a token is the user. A
      local process running as the same user can therefore still act as
      the user through REST, including changing the redaction policy or
      creating a token. Requests that carry `Authorization` or MCP headers
      are refused on the user-only routes, and browsers cannot send
      `Authorization` cross-origin. History search and intercept rules
      match stored values, so an agent can test guesses against them.
- [ ] MCP change notifications reach only 2026-07-28 clients
      (`subscriptions/listen`); 2025-era clients poll resources or tools.
- [ ] Without `PHANTOM_ACCESS_TOKEN` (the loopback default) the REST API
      and the realtime WebSocket ask for no sign-in; with it set, every
      request needs the sign-in session or the
      token (`docs/reference/access.md`). MCP always requires tokens.
      Standard OAuth for remote MCP is planned with Remote Access.
- [x] Docker images and the PostgreSQL path are covered by CI: the
      Migrations (PostgreSQL) job and the Docker Compose job, which builds
      both images, starts the local stack and checks the interface and API.
- [ ] The CA private key is protected by file permissions only (0600 in a
      0700 directory on POSIX; the profile ACL on Windows), not encrypted
      at rest; see `docs/guides/proxy/index.md`.
- [x] A CA created by an older version (no Subject Key Identifier) or close
      to expiry is flagged in Proxy › Settings › CA certificate, which can
      regenerate it (`GET /proxy/ca`, `POST /proxy/ca/regenerate`,
      `test_proxy_ca.py`).
- [x] Scans can be paused and resumed: a paused scan stops before its next
      request and keeps its worker; a pause lasts until Phantom stops
      (`test_scan_pause.py`, `docs/guides/scans.md`).
- [ ] Autopilot can wait for a yes on each of its research's data-changing
      test requests instead of approving them on its own, but that is an
      all-or-nothing choice made once, before the run starts, not a
      per-action distinction between destructive and harmless ones; it has
      no code context (it tests the live application only, not a reviewed
      source tree), and its goal and approval mode cannot be changed once
      a run has started; see `docs/guides/autopilot.md`.

---

## Planned

### Proxy
- [x] Match & replace rules: request line, headers and bodies of requests
      and responses, text or regex, optional scope limit, a tester
      (`docs/guides/proxy/match-replace.md`, `test_proxy_rewrite.py`)
- [x] Query language for HTTP history filtering: free words with `type:`,
      `body:`, `since:`, `until:`, `source:` and `label:`
      (`app/core/proxy/search_terms.py`, `docs/guides/proxy/history.md`)
- [x] Saved filters, bookmarks and request tags (stored on the backend)
      — backend `cd904ee`, interface `5c0de7f`, targets and findings
      `3973282`, tag page `204acd8`
- [x] Automate / intruder-style fuzzing from a captured request — backend
      `b17a509`, interface `f6748ac` (`docs/guides/intruder.md`)
- [x] HAR import and export, with optional redaction of cookies, tokens and
      credentials — backend `7f20bab`, interface `8248c63` (`docs/guides/proxy/har.md`)
- [x] WebSocket message history — backend `48866e8`, interface `14873fe`
      (`docs/guides/proxy/websocket.md`); intercept, edit and replay of messages planned
- [x] Capture size limits, retention policy and storage quota as settings
      — backend `15ce3c5`, interface `bd08433` (Proxy → Settings, `docs/guides/proxy/capture.md`)
- [x] CA management: fingerprint, validity and renewal warning, regenerate
      (Proxy › Settings › CA certificate, `test_proxy_ca.py`)
- [x] HTTP/2 interception; HTTP/3 (QUIC) evaluation — HTTP/2 inside
      CONNECT tunnels, stream by stream, with capture, intercept and match
      and replace (`test_proxy_http2.py`); HTTP/3 is evaluated in
      `docs/guides/proxy/protocols.md` and not supported.
- [x] Upstream proxy and SOCKS support: HTTP(S) and SOCKS5 with credentials
      and a bypass list for the proxy, replay, Repeater, Intruder and scans
      (`docs/guides/proxy/upstream.md`, `test_upstream_proxy.py`); plain
      `http://` browser traffic cannot use a SOCKS upstream

### Security & programmatic access
- [x] Server-side redaction service with independent policies for MCP
      results and exports; agents cannot widen their own access
      (`app/core/redaction/policy.py`, `app/mcp/disclosure.py`,
      `test_redaction*.py`, Settings › Privacy and Exports)
- [x] Generated GUI/REST/MCP parity matrix checked in CI
      (`scripts/parity.py`, the "Parity matrix is current" CI step)
- [x] MCP resources with subscriptions and notifications; polling as the
      fallback (`app/mcp/resources/`, `app/mcp/realtime.py`,
      `docs/agents/mcp-realtime.md`)

### Scanning
- [x] Pause and resume (`test_scan_pause.py`, `docs/guides/scans.md`)
- [x] Scheduled and recurring scans (`app/services/scan_schedules.py`,
      `test_scan_schedules.py`)
- [x] Remote scan workers (`scripts/scan_worker.py`,
      `docs/guides/execution-environments.md`)
- [x] Out-of-band interaction server for blind SSRF / XXE / RCE: HTTP
      callbacks on `PHANTOM_OOB_URL`, `{{interactsh-url}}` in signatures,
      the `blind-ssrf-oob` built-in and Proxy › OOB (`test_oob.py`,
      `docs/guides/oob.md`); DNS-only callbacks need a delegated zone and
      are not built
- [x] Authenticated scanning: a scan signs in as a session account (headers
      and cookie jar, login recipes with refresh), stops when the site keeps
      refusing it and marks the account expired (`test_scan_accounts.py`,
      `docs/guides/scans.md`); Intruder attacks sign in the same way
      (`test_intruder_accounts.py`)

### Reconnaissance modules
- [x] Subdomain enumeration: passive via crt.sh and SecurityTrails, active
      by common names with wildcard detection (Assets › Discover › Find
      subdomains, `test_assets_resolve.py`)
- [x] DNS resolution and record enumeration: zone import, and Resolve
      names (A, AAAA, canonical names, and MX, NS and TXT of domains;
      `test_assets_resolve.py`)
- [x] Port scanning and service detection: Assets › Discover › Scan ports
      connect-scans common ports of in-scope hosts under the scope and
      engagement rules and reads greetings for the product
      (`test_assets_ports.py`); nmap results can still be imported for
      full scans
- [x] Technology fingerprinting: passive from history, and active by Probe
      web services (`test_assets_probe.py`, `docs/guides/assets.md`)
- [x] JavaScript analysis: Analyze scripts adds the endpoints named in
      captured JavaScript to the inventory (`test_assets_scripts.py`);
      secrets in responses are found by the credentials signature and
      masked on screen
- [x] API discovery (REST, GraphQL, WebSocket) — OpenAPI paths probed by
      the crawler, OpenAPI and GraphQL imports, passive entry points from
      traffic, active GraphQL introspection (`test_assets_introspect.py`)
      and WebSocket upgrade handshakes (`test_assets_websockets.py`).
- [x] Asset inventory and change tracking — inventory,
      interface, change history, scheduled passive sync and on-demand
      active discovery (ports, web services, certificates, subdomains,
      DNS) and scheduled active re-checking under the scope and
      engagement rules (`test_assets_recheck.py`) done.

### Research workflow
- [ ] Research Object Model: provenance-linked assets, traffic, tests,
      evidence and findings (`docs/architecture.md`)
- [x] Notes interface (`views/NotesView.vue`, `docs/guides/notes.md`)
- [x] Skills page, composer skill picker, loaded-skills chip and the
      full built-in collection (`docs/skills/index.md`)
- [x] Workflows: chain approved steps into reusable pipelines
      (`views/WorkflowsView.vue`, `docs/guides/workflows.md`)
- [x] Reporting interface, platform formats (HackerOne, Bugcrowd) and DOCX
      export (`test_reports_docx.py`, `docs/guides/reports.md`)
- [x] Bug bounty platform integration: scope import and sync for
      HackerOne and Bugcrowd; reports are handed off as drafts with a
      submit link, by design Phantom never writes to a platform
      (`docs/guides/programs.md`)
- [x] Settings screen for scanner defaults and the rest of the app: Settings
      › Scans (`test_scan_defaults.py`), with privacy, appearance,
      diagnostics, plugins, webhooks, environments and AI beside it; proxy
      settings are under Proxy › Settings

### Assessments
- [ ] Operation plans that run: an agent behind the dispatcher and a live plan
      view (`docs/roadmap/m11-autonomous-operations.md`)
- [ ] A guided start with accounts, code, documents and focus areas
      (LAUNCH in `docs/roadmap/m10-code-and-autonomy.md`)
- [ ] Knowledge from connected MCP servers, read-only
      (KNOWLEDGE in `docs/roadmap/m7-ai-research.md`)
- [ ] New CVEs at a glance, those matching the inventory first
      (INTEL in `docs/roadmap/m10-code-and-autonomy.md`)

### Platform
- [ ] Authentication and user accounts
- [ ] Multi-user workspaces and roles
- [x] Plugins: report formats, importers and body views, with consent,
      isolated calls and a lifecycle (`docs/plugins/index.md`)
- [ ] Plugins for scan engines, interface panels and service adapters —
      *Progress:* service adapters done (`app/core/plugins/adapters.py`);
      scan engine and panel plugins open.
- [x] Encrypted secrets storage: every stored secret is encrypted with the
      configuration key, which can be rotated without losing them
      (`PHANTOM_CONFIG_KEY_PREVIOUS`, `scripts/rotate_config_key.py`,
      `test_config_rotation.py`, `docs/reference/config-key.md`)
- [ ] Licensing and editions
- [ ] Desktop packaging
