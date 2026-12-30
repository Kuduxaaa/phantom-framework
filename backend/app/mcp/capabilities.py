"""
Capability manifest: what the workstation can do, and through which
interface.

Each capability names its REST routes (`METHOD /path`, without the API
prefix), MCP tools and resources, interface calls (`group.function` in
`frontend/src/api/resources.ts`, or `link:<file>:<path>` for URLs built
outside it) and policy. `scripts/parity.py` checks this
manifest against the live route table, the MCP registry and the
interface source, and renders `docs/roadmap/parity-matrix.md` from it;
`tests/test_parity.py` fails when an interface entry point is not
declared here or exempted with a reason.
"""

from dataclasses import dataclass
from typing import Dict, Tuple


@dataclass(frozen=True)
class Capability:
    """
    One capability and its entry points.

    Attributes:
        name: Capability name as shown in the matrix.
        rest: REST routes, e.g. `GET /workspace`.
        mcp: MCP tool names and resource URIs (templates as registered).
        protocol: MCP protocol methods that serve it without a tool, e.g.
            `subscriptions/listen`.
        gui: Interface calls (`workspaceApi.get`, `link:PProxyDetailMessages:/flows/{}/...`).
        tests: Test modules that cover it (under backend/tests or
            frontend/src/**/__tests__).
        policy: Policy that applies across interfaces.
        status: `available`, `planned` or `schema only`.
        notes: Per-interface remarks shown next to Yes/No, e.g.
            {'mcp': 'redacted'}.
    """

    name:     str
    rest:     Tuple[str, ...] = ()
    mcp:      Tuple[str, ...] = ()
    protocol: Tuple[str, ...] = ()
    gui:      Tuple[str, ...] = ()
    tests:    Tuple[str, ...] = ()
    policy:   str = 'Required'
    status:   str = 'available'
    notes:    Tuple[Tuple[str, str], ...] = ()

    @property
    def note(self) -> Dict[str, str]:
        """
        Interface remarks keyed by column (gui, rest, mcp).
        """

        return dict(self.notes)


def payload_routes(*routes: str) -> Tuple[str, ...]:
    """
    Routes of the payload library (`docs/guides/payloads.md`).

    Args:
        *routes: `METHOD /path` below `/payloads`.

    Returns:
        The full routes.
    """

    found = []

    for route in routes:
        method, path = route.split(' ', 1)
        found.append(f'{method} /payloads{path}')

    return tuple(found)


from app.mcp.capabilities_bounty import BOUNTY
from app.mcp.capabilities_bridge import BRIDGE
from app.mcp.capabilities_files import FILES
from app.mcp.capabilities_providers import PROVIDERS
from app.mcp.capabilities_skills import SKILLS


CAPABILITIES: Tuple[Capability, ...] = (
    Capability(
        name   = 'System and engine information',
        rest   = ('GET /system/info',),
        mcp    = ('system_info',),
        gui    = ('systemApi.info',),
        tests  = ('test_api.py', 'test_mcp.py'),
        policy = 'Read-only',
    ),
    Capability(
        name   = 'First-run setup (onboarding)',
        rest   = ('GET /system/setup', 'POST /system/setup/complete'),
        gui    = ('systemApi.setup', 'systemApi.completeSetup'),
        tests  = ('test_setup.py', 'setupGuard.spec.ts', 'onboardingSteps.spec.ts'),
        policy = 'User only; an install that already holds workspace counts as set up; agents refused',
        notes  = (
            ('mcp', 'not exposed: setup is a user interface concern'),
            ('gui', 'full-screen onboarding at /welcome (language, theme, first workspace, agent connection, done); Settings > Appearance > Run setup again'),
        ),
    ),
    Capability(
        name   = 'Diagnostics',
        rest   = ('GET /system/diagnostics',),
        gui    = ('systemApi.diagnostics',),
        tests  = ('test_diagnostics.py', 'diagnostics.spec.ts'),
        policy = 'User only: names local paths and the platform; agents refused',
        notes  = (
            ('mcp', 'not exposed: diagnostics name local paths; system_info covers what agents need'),
            ('gui', 'Settings > Diagnostics: overall state, every component with its facts, Check again, Copy report'),
        ),
    ),
    Capability(
        name   = 'Emergency stop',
        rest   = ('GET /system/halt', 'POST /system/halt', 'POST /system/resume'),
        gui    = ('systemApi.haltState', 'systemApi.halt', 'systemApi.resume'),
        tests  = ('test_safety.py',),
        policy = 'User only; while on, scans, attacks, Repeater sends and replays are refused for everyone, agents included; capture goes on; survives a restart',
        notes  = (
            ('mcp', 'not exposed: stopping and lifting are user decisions; agent calls that would send traffic are refused with engagement_halted while it is on'),
            ('gui', 'Stop all active work in the command palette; a banner on every page with Resume while on; Diagnostics shows the state'),
        ),
    ),
    Capability(
        name   = 'Request collections',
        rest   = (
            'GET /collections', 'POST /collections', 'POST /collections/import', 'POST /collections/import-openapi', 'POST /collections/import-postman', 'POST /collections/import-graphql',
            'GET /collections/{collection_id}', 'PATCH /collections/{collection_id}',
            'DELETE /collections/{collection_id}', 'GET /collections/{collection_id}/export',
            'POST /collections/{collection_id}/items', 'PATCH /collections/{collection_id}/items/{item_id}',
            'DELETE /collections/{collection_id}/items/{item_id}',
        ),
        mcp    = ('collection_list', 'collection_get', 'collection_create', 'collection_add', 'collection_import_openapi', 'collection_import_postman', 'collection_import_graphql'),
        gui    = ('collectionsApi.list', 'collectionsApi.create', 'collectionsApi.importOne', 'collectionsApi.importOpenApi', 'collectionsApi.importPostman', 'collectionsApi.importGraphql', 'collectionsApi.get', 'collectionsApi.update', 'collectionsApi.remove', 'collectionsApi.exportOne', 'collectionsApi.addItem', 'collectionsApi.updateItem', 'collectionsApi.removeItem'),
        tests  = ('test_collections.py', 'test_openapi_import.py', 'test_postman_import.py', 'test_graphql_import.py'),
        policy = 'Reading needs http_evidence.read, changing http_evidence.update; agents see credentials masked and cannot store masked text back; nothing is sent from a collection',
        notes  = (
            ('mcp', 'Agents list, read, create, add and import an OpenAPI/Swagger description, a Postman collection or a GraphQL introspection result; renaming, reordering, deleting and export/JSON-import stay with the user'),
            ('gui', 'Collections tool in Proxy: save a Repeater tab, open a definition as a new tab, reorder, rename, export, import JSON, import an OpenAPI/Swagger description, a Postman collection or a GraphQL introspection result'),
        ),
    ),
    Capability(
        name   = 'Sequencer (token randomness)',
        rest   = ('POST /sequencer/analyze',),
        mcp    = ('sequencer_analyze',),
        gui    = ('sequencerApi.analyze',),
        tests  = ('test_sequencer_stats.py', 'test_sequencer_api.py'),
        policy = 'Reading tokens from history needs http_evidence.read; the report holds statistics only, never the tokens',
        notes  = (
            ('gui', 'Sequencer tool in Proxy: tokens from a cookie, a header or a body pattern over the flows a history search finds, or pasted; verdict, effective bits by position, FIPS 140-2 tests and limitations'),
        ),
    ),
    Capability(
        name   = 'Typed scope entries',
        rest   = ('GET /scope/entries', 'GET /scope/check', 'POST /scope/entries', 'PATCH /scope/entries/{entry_id}', 'DELETE /scope/entries/{entry_id}'),
        mcp    = ('scope_entries', 'scope_exclude', 'scope_entry_remove', 'phantom://scope'),
        gui    = ('scopeApi.list', 'scopeApi.check', 'scopeApi.add', 'scopeApi.update', 'scopeApi.remove'),
        tests  = ('test_scope_api.py', 'test_scope_entries.py', 'scopeEntries.spec.ts'),
        policy = 'engagement.read to list, engagement.update to change; agents only narrow (add exclusions, remove inclusions); the scope in effect is recomputed from the entries and their dates, bumping the policy version',
        notes  = (
            ('mcp', 'no tool adds an inclusion, lifts an exclusion or edits an entry: widening is the user decision'),
            ('rest', 'GET /scope/check runs the scan-start scope test for a typed address so a form can warn before it submits; the agent reads scope through scope_entries'),
            ('gui', 'Scope card on the workspace page: entries with kind, eligibility, dates and wording, add with details, edit, eligibility, copy and remove from the row menu'),
        ),
    ),
    Capability(
        name   = 'Engagement rules and decisions',
        rest   = ('GET /engagement', 'PUT /engagement', 'GET /engagement/decisions'),
        mcp    = ('engagement_get', 'engagement_decisions'),
        gui    = ('engagementApi.get', 'engagementApi.update', 'engagementApi.decisions'),
        tests  = ('test_engagement.py', 'test_engagement_rules.py', 'engagement.spec.ts'),
        policy = 'Reading needs engagement.read; changing the rules is user only and bumps the policy version; every scan, attack, Repeater send and replay asks the gate (active testing, dates, windows, daily budget counted per request) and is recorded',
        notes  = (
            ('mcp', 'read only: agents check the rules before planning; a refused send fails with engagement_refused'),
            ('gui', 'Engagement rules card on the workspace page: active testing switch, daily budget with the count of today, time zone, dates, testing windows, recent decisions'),
        ),
    ),
    Capability(
        name   = 'Workspace details',
        rest   = ('GET /workspace',),
        mcp    = ('workspace_get', 'phantom://workspace'),
        gui    = ('workspaceApi.get',),
        tests  = ('test_api.py', 'test_mcp.py', 'test_mcp_resources.py'),
    ),
    Capability(
        name   = 'Scope and policy review',
        rest   = ('PATCH /workspace',),
        mcp    = ('workspace_update',),
        gui    = ('workspaceApi.update',),
        tests  = ('test_scope.py', 'test_mcp.py', 'test_agent_permissions.py'),
        policy = 'Enforced on backend; agents change scope with engagement.update',
    ),
    Capability(
        name   = 'Targets',
        rest   = (
            'GET /targets',
            'POST /targets',
            'PATCH /targets/{target_id}',
            'DELETE /targets/{target_id}',
        ),
        mcp    = ('target_list', 'target_get', 'target_create', 'target_update', 'target_delete'),
        gui    = ('targetsApi.list', 'targetsApi.create', 'targetsApi.update', 'targetsApi.remove'),
        tests  = ('test_api.py', 'test_mcp.py'),
        policy = 'Scope-checked',
    ),
    Capability(
        name   = 'Proxy lifecycle and settings',
        rest   = (
            'GET /proxy/status',
            'POST /proxy/start',
            'POST /proxy/stop',
            'GET /proxy/settings',
            'PUT /proxy/settings',
            'GET /proxy/ca.pem',
        ),
        mcp    = (
            'proxy_status', 'proxy_start', 'proxy_stop', 'proxy_settings_get',
            'proxy_settings_update', 'proxy_ca_certificate', 'phantom://proxy/status',
        ),
        gui    = (
            'proxyApi.status', 'proxyApi.start', 'proxyApi.stop', 
            'proxyApi.settings', 'proxyApi.saveSettings',
        ),
        tests  = ('test_proxy_settings.py', 'test_mcp.py'),
        policy = 'Loopback default',
        notes  = (('gui', 'CA download via `ca_cert_url`'),),
    ),
    Capability(
        name   = 'Proxy CA',
        rest   = ('GET /proxy/ca', 'POST /proxy/ca/regenerate'),
        gui    = ('proxyApi.ca', 'proxyApi.regenerateCa'),
        tests  = ('test_proxy_ca.py',),
        policy = 'Regenerating is user only: every browser must trust the new certificate',
        notes  = (
            ('mcp', 'not exposed: the public certificate is `proxy_ca_certificate`; replacing the CA is for the user alone'),
            ('gui', 'Proxy > Settings > CA certificate'),
        ),
    ),
    Capability(
        name   = 'Upstream proxy',
        rest   = ('GET /proxy/upstream', 'PUT /proxy/upstream', 'POST /proxy/upstream/test'),
        gui    = ('proxyApi.upstream', 'proxyApi.saveUpstream', 'proxyApi.testUpstream'),
        tests  = ('test_upstream_proxy.py',),
        policy = 'Saving and testing are user only; the password is encrypted at rest and never returned',
        notes  = (
            ('mcp', 'not exposed: the user alone decides where research traffic goes'),
            ('gui', 'Proxy > Settings > Upstream proxy'),
        ),
    ),
    Capability(
        name   = 'Upstream TLS verification',
        rest   = ('GET /proxy/tls', 'PUT /proxy/tls'),
        gui    = ('proxyApi.tls', 'proxyApi.saveTls'),
        tests  = ('test_upstream_tls.py', 'test_tls_policy.py', 'upstreamTls.spec.ts'),
        policy = 'Verify by default; exceptions explicit',
        notes  = (
            ('mcp', 'not exposed: widening TLS exceptions stays a user decision'),
            ('gui', 'Proxy settings > Upstream TLS; one-click host exception on a failed request'),
        ),
    ),
    Capability(
        name   = 'HTTP/2 inside tunnels',
        rest   = ('GET /proxy/protocols', 'PUT /proxy/protocols'),
        gui    = ('proxyApi.protocols', 'proxyApi.saveProtocols'),
        tests  = ('test_proxy_http2.py', 'test_proxy_protocols.py'),
        policy = 'On by default; offered to the client only when the server chose h2; every stream is captured, intercepted and rewritten like an HTTP/1.1 exchange',
        notes  = (
            ('mcp', 'not exposed: agents read the captured HTTP/2 exchanges like any flow'),
            ('gui', 'Proxy settings > HTTP/2'),
        ),
    ),
    Capability(
        name   = 'Capture inspection',
        rest   = (
            'GET /flows',
            'GET /flows/hosts',
            'GET /flows/{flow_id}',
            'GET /flows/{flow_id}/body/{part}',
            'DELETE /flows',
        ),
        mcp    = ('flow_list', 'flow_hosts', 'flow_get', 'flow_body', 'flow_clear', 'phantom://flows/recent'),
        gui    = (
            'proxyApi.flows', 'proxyApi.flow', 'proxyApi.hosts', 'proxyApi.clear',
            'link:PProxyDetailMessages:/flows/{}/body/{}',
        ),
        tests  = ('test_proxy_content.py', 'test_mcp.py', 'test_mcp_redaction.py'),
        policy = 'Masked in GUI; MCP redacted by policy; clearing refused for agents',
        notes  = (('mcp', 'redacted; flow_clear needs http_evidence.delete'),),
    ),
    Capability(
        name   = 'Research browser',
        rest   = ('GET /browser', 'POST /browser', 'DELETE /browser', 'DELETE /browser/profile', 'GET /browser/pages', 'POST /browser/screenshots'),
        gui    = ('browserApi.status', 'browserApi.launch', 'browserApi.stop', 'browserApi.deleteProfile', 'browserApi.pages', 'browserApi.screenshot'),
        tests  = ('test_research_browser.py', 'test_browser_evidence.py'),
        policy = 'Opened and closed by the user; launched only while the proxy captures into the workspace; a dedicated profile; certificates accepted by pin; DevTools on loopback and never reported',
        notes  = (
            ('mcp', 'agents drive it with the browser_* tools (Browser sessions and driving)'),
            ('gui', 'Proxy header: Browser menu to open, close and delete the profile'),
        ),
    ),
    Capability(
        name   = 'Browser sessions and driving',
        rest   = (
            'GET /browser/sessions', 'POST /browser/sessions', 'DELETE /browser/sessions/{name}',
            'POST /browser/sessions/{name}/control', 'POST /browser/sessions/{name}/open', 'POST /browser/sessions/{name}/act',
            'GET /browser/sessions/{name}/screen', 'POST /browser/sessions/{name}/input', 'POST /browser/sessions/{name}/account',
            'GET /browser/steps', 'GET /browser/steps/{step_id}/picture', 'POST /browser/steps/{step_id}/evidence',
            'POST /findings/{finding_id}/browser-proof',
        ),
        mcp    = ('browser_open', 'browser_act', 'browser_read', 'browser_sessions', 'browser_steps', 'browser_evidence', 'browser_prove'),
        gui    = (
            'driveApi.state', 'driveApi.openSession', 'driveApi.closeSession', 'driveApi.control', 'driveApi.open', 'driveApi.act', 'link:resources:/browser/sessions/{}/screen', 'driveApi.input', 'driveApi.saveAccount',
            'driveApi.steps', 'link:resources:/browser/steps/{}/picture', 'driveApi.evidence', 'driveApi.prove',
        ),
        tests  = ('test_browser_guard.py', 'test_browser_drive.py', 'browserDrive.spec.ts'),
        policy = (
            'An agent opens only addresses in scope, under the engagement rules and the emergency stop; a submit, delete or payment, and every request that changes data, waits for the user\'s approval '
            'or is held back; the user can take over at any time; page content is untrusted data and redacted for agents; typed passwords are never recorded'
        ),
        notes  = (
            ('mcp', 'taking over, the live view, its input and saving an account are for the user'),
            ('gui', 'Browser page: live view, sessions per account and the steps with their requests'),
        ),
    ),
    Capability(
        name   = 'Session profiles (test accounts)',
        rest   = (
            'GET /session-profiles', 'POST /session-profiles',
            'GET /session-profiles/{profile_id}', 'PATCH /session-profiles/{profile_id}',
            'DELETE /session-profiles/{profile_id}', 'POST /session-profiles/{profile_id}/check',
        ),
        mcp    = ('session_profile_list', 'session_profile_check'),
        gui    = ('sessionProfilesApi.list', 'sessionProfilesApi.create', 'sessionProfilesApi.update', 'sessionProfilesApi.remove', 'sessionProfilesApi.check'),
        tests  = ('test_session_profiles.py', 'test_session_profile_apply.py', 'sessionProfiles.spec.ts'),
        policy = 'Values encrypted with the configuration key and never returned; only the user creates, changes or deletes; agents see names, roles and health and run checks under scope and the engagement rules',
        notes  = (
            ('mcp', 'no create, update or delete: identities are credentials only the user provides'),
            ('gui', 'Workspace page: Test accounts card with health, check, edit and delete; Repeater tab settings: Send as'),
        ),
    ),
    Capability(
        name   = 'Session login recipes',
        rest   = (
            'GET /session-profiles/{profile_id}/login', 'PUT /session-profiles/{profile_id}/login',
            'POST /session-profiles/{profile_id}/login/draft', 'POST /session-profiles/{profile_id}/login/run',
        ),
        gui    = ('sessionProfilesApi.login', 'sessionProfilesApi.saveLogin', 'sessionProfilesApi.draftLogin', 'sessionProfilesApi.runLogin'),
        tests  = ('test_session_login.py',),
        policy = 'Credentials only as named references in recipes, their values encrypted and never returned; steps sent through the replay tool and recorded with credentials scrubbed; only the user saves, drafts or runs a recipe; a failed scheduled refresh pauses until the user runs it again',
        notes  = (
            ('mcp', 'not exposed: recipes handle credentials only the user provides'),
            ('gui', 'Workspace page: Test accounts, Login recipe panel of each account'),
        ),
    ),
    Capability(
        name   = 'Access token sign-in',
        rest   = ('GET /access/session', 'POST /access/session', 'DELETE /access/session'),
        gui    = ('link:access:/access/session',),
        tests  = ('test_access_token.py',),
        policy = 'Only when PHANTOM_ACCESS_TOKEN is set; HttpOnly SameSite=Strict HMAC cookie or bearer token; failed sign-ins throttled per address',
        notes  = (
            ('mcp', 'not applicable: /mcp authenticates agents with their own tokens'),
            ('gui', 'Sign-in screen before the app mounts when the workstation has an access token'),
        ),
    ),
    Capability(
        name   = 'Session labels',
        rest   = ('PUT /proxy/session-label',),
        gui    = ('proxyApi.sessionLabel',),
        tests  = ('test_session_label.py', 'historySearch.spec.ts'),
        policy = 'Labels traffic captured from now on; kept in memory only, so a restart starts unlabelled',
        notes  = (
            ('mcp', 'not exposed: which account the browser is signed in as is for the user to state; agents read labels on flows and search with label:'),
            ('gui', 'Proxy header: session label field; label shown on history rows and searchable with label:'),
        ),
    ),
    Capability(
        name   = 'Capture filters and body limits',
        rest   = ('GET /proxy/capture', 'PUT /proxy/capture'),
        mcp    = ('proxy_capture_get',),
        gui    = ('captureApi.settings', 'captureApi.save'),
        tests  = ('test_capture_filters.py', 'test_capture_rules.py', 'test_capture_budget.py', 'test_mcp_capture.py', 'captureLimits.spec.ts'),
        policy = 'Bounded rules and memory; traffic always relayed',
        notes  = (
            ('mcp', 'read only: what is recorded stays a user decision'),
            ('gui', 'Proxy settings: what gets recorded (scope, static preset, rules, live counters) and memory'),
        ),
    ),
    Capability(
        name   = 'History retention, pruning and storage statistics',
        rest   = (
            'GET /proxy/retention',
            'PUT /proxy/retention',
            'GET /flows/stats',
            'POST /flows/prune',
            'GET /proxy/bodies',
            'POST /proxy/bodies/verify',
        ),
        mcp    = ('proxy_retention_get', 'flow_stats', 'flow_prune', 'flow_prune_apply'),
        gui    = ('captureApi.retention', 'captureApi.saveRetention', 'captureApi.stats', 'captureApi.prune', 'captureApi.bodies', 'captureApi.verifyBodies'),
        tests  = ('test_retention_prune.py', 'test_retention_kept.py', 'test_retention_schedule.py', 'test_mcp_capture.py', 'captureLimits.spec.ts', 'test_flow_blobs.py'),
        policy = 'Annotated flows kept by default; a real prune needs http_evidence.delete; the policy is user-only',
        notes  = (
            ('mcp', 'flow_prune previews; flow_prune_apply deletes (destructive, http_evidence.delete); policy changes are refused'),
            ('gui', 'Proxy settings: storage stats, body store and its integrity check, policy, cleanup preview and confirmed cleanup'),
        ),
    ),
    Capability(
        name   = 'History flow delete',
        rest   = (
            'DELETE /flows/{flow_id}',
            'POST /flows/delete',
        ),
        mcp    = ('flow_delete',),
        gui    = ('proxyApi.deleteFlow', 'proxyApi.deleteFlows'),
        tests  = ('test_flow_delete.py', 'flowDelete.spec.ts'),
        policy = 'Annotations, frames and attack references go with the flows; agents need http_evidence.delete',
        notes  = (
            ('mcp', 'destructive; refused without http_evidence.delete'),
            ('gui', 'History: row menu, bulk bar, Delete key and request panel, each confirmed in place'),
        ),
    ),
    Capability(
        name   = 'HAR import and export',
        rest   = (
            'GET /flows/export.har',
            'GET /flows/export.har/review',
            'POST /flows/import',
        ),
        mcp    = ('flow_export_har', 'flow_import_har'),
        gui    = ('proxyApi.importHar', 'link:har:/flows/export.har', 'link:har:/flows/export.har/review'),
        tests  = (
            'test_har_export.py', 'test_har_export_limits.py', 'test_har_import.py', 'test_har_roundtrip.py',
            'test_har_parsing.py', 'test_mcp_har.py', 'test_har_export_review.py', 'har.spec.ts',
        ),
        policy = 'Export redaction policy (REST); MCP redaction policy (MCP); bounded',
        notes  = (
            ('mcp', 'redacted, bounded document'),
            ('gui', 'History: HAR menu (filters or selection, masked or as captured), row menu, import panel with dry run'),
        ),
    ),
    Capability(
        name   = 'WebSocket sessions and frames',
        rest   = (
            'GET /flows/{flow_id}/frames',
            'GET /flows/{flow_id}/frames/export.jsonl',
            'GET /flows/{flow_id}/frames/{seq}',
        ),
        mcp    = ('ws_frames_list', 'ws_frame_get'),
        gui    = ('wsApi.frames', 'wsApi.frame', 'link:websocket:/flows/{}/frames/export.jsonl'),
        tests  = (
            'test_websocket_capture.py', 'test_websocket_parser.py', 'test_websocket_api.py',
            'test_websocket_har.py', 'test_websocket_retention.py', 'test_mcp_websocket.py',
            'websocket.spec.ts',
        ),
        policy = 'Export redaction policy (REST export); MCP redaction policy (MCP); bounded capture',
        notes  = (
            ('mcp', 'redacted, bounded payloads'),
            ('gui', 'History: WS rows and type filter; Messages tab with filters, live append, payload viewer, JSON lines export'),
        ),
    ),
    Capability(
        name   = 'Intruder attacks (drafts, positions, estimate)',
        rest   = (
            'GET /attacks',
            'POST /attacks',
            'POST /attacks/positions',
            'GET /attacks/{attack_id}',
            'PATCH /attacks/{attack_id}',
            'DELETE /attacks/{attack_id}',
            'POST /attacks/{attack_id}/estimate',
        ),
        mcp    = ('attack_create', 'attack_estimate', 'attack_get'),
        gui    = (
            'intruderApi.list', 'intruderApi.create', 'intruderApi.positions', 'intruderApi.get',
            'intruderApi.update', 'intruderApi.remove', 'intruderApi.estimate',
        ),
        tests  = (
            'test_intruder_template.py', 'test_intruder_strategies.py', 'test_intruder_processing.py',
            'test_intruder_api.py', 'test_intruder_isolation.py', 'test_mcp_intruder.py', 'intruder.spec.ts',
        ),
        policy = 'Workspace-isolated; collections reachable by the payload rules; limits enforced on backend',
        notes  = (
            ('mcp', 'redacted; masked placeholders refused'),
            ('gui', 'Proxy > Intruder: template editor with § marking and Auto, strategies, payload sets, processing, matchers, options, live estimate; Send to Intruder from History, the request panel and Repeater'),
        ),
    ),
    Capability(
        name   = 'Intruder run control',
        rest   = (
            'POST /attacks/{attack_id}/start',
            'POST /attacks/{attack_id}/pause',
            'POST /attacks/{attack_id}/resume',
            'POST /attacks/{attack_id}/cancel',
        ),
        mcp    = ('attack_start', 'attack_pause', 'attack_cancel'),
        gui    = ('intruderApi.start', 'intruderApi.pause', 'intruderApi.resume', 'intruderApi.cancel'),
        tests  = ('test_intruder_executor.py', 'test_intruder_accounts.py', 'test_intruder_control.py', 'test_intruder_payloads.py', 'test_mcp_intruder.py'),
        policy = 'Scope checked per request; upstream TLS policy; quotas and rate limits on backend; agent quotas',
        notes  = (
            ('mcp', 'agent quotas (10,000 requests, 10/s); refused in preview mode; resume is a user action'),
            ('gui', 'header controls with live progress, rate, errors and matched'),
        ),
    ),
    Capability(
        name   = 'Intruder results',
        rest   = (
            'GET /attacks/{attack_id}/results',
            'GET /attacks/{attack_id}/results/export',
            'GET /attacks/{attack_id}/results/original',
            'GET /attacks/{attack_id}/results/{index}',
            'POST /attacks/{attack_id}/results/{index}/save',
        ),
        mcp    = ('attack_results', 'attack_result_get'),
        gui    = (
            'intruderApi.results', 'intruderApi.result', 'intruderApi.original', 'intruderApi.saveResult',
            'link:intruderQuery:/attacks/{}/results/export',
        ),
        tests  = ('test_intruder_results.py', 'test_intruder_isolation.py', 'test_mcp_intruder.py'),
        policy = 'Export redaction policy (REST export); MCP redaction policy (MCP); saved to history on demand only',
        notes  = (
            ('mcp', 'redacted, captured payloads masked whole, bounded bodies'),
            ('gui', 'live virtualized table, server sort and filters, detail with payloads marked, Repeater, Comparer, save, payloads, finding, export'),
        ),
    ),
    Capability(
        name   = 'Intruder agent policy',
        rest   = ('GET /settings/intruder', 'PUT /settings/intruder'),
        gui    = ('intruderApi.settings', 'intruderApi.saveSettings'),
        tests  = ('test_intruder_api.py', 'test_mcp_intruder.py'),
        policy = 'User only; agents refused',
        notes  = (
            ('mcp', 'not writable by agents; its effect is reported by attack_start'),
            ('gui', 'Settings > Privacy > Agents and Intruder'),
        ),
    ),
    Capability(
        name   = 'Workflows',
        rest   = (
            'GET /workflows/nodes', 'GET /workflows/templates', 'POST /workflows/check',
            'GET /workflows', 'POST /workflows', 'POST /workflows/from-template/{key}',
            'GET /workflows/{workflow_id}', 'PATCH /workflows/{workflow_id}', 'DELETE /workflows/{workflow_id}',
            'GET /workflows/{workflow_id}/versions', 'POST /workflows/{workflow_id}/versions/{version}/restore',
            'GET /workflows/{workflow_id}/runs', 'POST /workflows/{workflow_id}/runs',
            'GET /workflow-runs/{run_id}', 'POST /workflow-runs/{run_id}/approve',
            'POST /workflow-runs/{run_id}/cancel', 'POST /workflow-runs/{run_id}/resume',
        ),
        gui    = (
            'workflowsApi.nodes', 'workflowsApi.templates', 'workflowsApi.check', 'workflowsApi.list', 'workflowsApi.create', 'workflowsApi.fromTemplate',
            'workflowsApi.update', 'workflowsApi.remove', 'workflowsApi.versions', 'workflowsApi.restore', 'workflowsApi.runs', 'workflowsApi.start',
            'workflowsApi.run', 'workflowsApi.approve', 'workflowsApi.cancel', 'workflowsApi.resume',
        ),
        mcp    = ('workflow_list', 'workflow_options', 'workflow_create', 'workflow_update'),
        tests  = ('test_workflows.py', 'workflowGraph.spec.ts'),
        policy = 'Agents only draft, turned off; turning on, starting and deleting are the user\'s; approved nodes only; authorization at execution; approval nodes stop for the user; attended nodes refused in unattended runs; limits enforced on backend',
        notes  = (
            ('mcp', 'list, options, create and redo a draft an agent made while it is off; turning on, running, approving and deleting are not exposed'),
            ('gui', 'Workflows: describe one in words for the agent to draft, ready-made ones, an open one as a page with its triggers, steps, runs and versions'),
        ),
    ),
    Capability(
        name   = 'Agent approvals',
        rest   = ('GET /agent-approvals/mode', 'PUT /agent-approvals/mode', 'GET /agent-approvals', 'POST /agent-approvals/{approval_id}/decision'),
        gui    = ('approvalsApi.mode', 'approvalsApi.saveMode', 'approvalsApi.list', 'approvalsApi.decide'),
        tests  = ('test_agent_approvals.py', 'approvals.spec.ts'),
        policy = 'User only; an agent scan or attack waits for a one-time approval per token, operation and host',
        notes  = (
            ('mcp', 'scan_start and attack_start answer approval_required with the request id; agents cannot decide or change the mode'),
            ('gui', 'Settings > Privacy > Agent approvals, with a notification per request'),
        ),
    ),
    Capability(
        name   = 'Audit integrity',
        rest   = ('GET /connections/activity/integrity', 'POST /connections/activity/seal', 'GET /connections/activity/export'),
        gui    = ('connectionsApi.auditIntegrity', 'connectionsApi.sealAudit', 'link:PAuditIntegrity:/connections/activity/export'),
        tests  = ('test_audit_integrity.py', 'auditIntegrity.spec.ts'),
        policy = 'User only; the trail is sealed every minute in hash-chained blocks, retention removes whole sealed blocks only, export carries seals and row digests',
        notes  = (
            ('mcp', 'not exposed: agents cannot read or seal the trail that records them'),
            ('gui', 'Settings > AI & Agents > Activity: integrity line with the head hash, Verify now and Export trail (a download link)'),
        ),
    ),
    Capability(
        name   = 'Webhooks',
        rest   = (
            'GET /webhooks/events',
            'GET /webhooks',
            'POST /webhooks',
            'PATCH /webhooks/{webhook_id}',
            'POST /webhooks/{webhook_id}/rotate',
            'DELETE /webhooks/{webhook_id}',
            'GET /webhooks/{webhook_id}/deliveries',
            'POST /webhooks/{webhook_id}/deliveries/{delivery_id}/redeliver',
            'POST /webhooks/{webhook_id}/ping',
        ),
        gui    = (
            'webhooksApi.events', 'webhooksApi.list', 'webhooksApi.create', 'webhooksApi.update', 'webhooksApi.rotate',
            'webhooksApi.remove', 'webhooksApi.deliveries', 'webhooksApi.redeliver', 'webhooksApi.ping',
        ),
        tests  = ('test_webhooks.py', 'webhooks.spec.ts'),
        policy = 'User only; documented events only, payloads masked; HMAC-SHA256 signature with a timestamp and delivery id; https to other machines, local receivers confirmed by host and port, metadata and Phantom ports refused, no redirects; retried with backoff, newest 200 deliveries kept',
        notes  = (
            ('mcp', 'not exposed: a webhook sends workspace events off the machine, which is the user\'s decision'),
            ('gui', 'Settings > Integrations: webhooks with events and workspace, secret shown once, ping, delivery log with send again, rotate, turn off, delete'),
        ),
    ),
    Capability(
        name   = 'Evidence check',
        rest   = ('POST /references/resolve',),
        gui    = ('referencesApi.resolve',),
        tests  = ('test_ai_evaluation.py', 'evidence.spec.ts'),
        policy = 'User only; resolves [[kind:id]] references of replies, stores nothing',
        notes  = (
            ('mcp', 'not exposed: agents read objects through their own grants; the check is for the user reading their answers'),
            ('gui', 'Agent page: evidence line under each complete reply, labels and missing state on its references'),
        ),
    ),
    Capability(
        name   = 'Plugins',
        rest   = (
            'GET /plugins',
            'GET /plugins/contributions',
            'POST /plugins',
            'POST /plugins/{plugin_id}/enable',
            'POST /plugins/{plugin_id}/disable',
            'PATCH /plugins/{plugin_id}',
            'DELETE /plugins/{plugin_id}',
            'GET /flows/{flow_id}/body/{part}/render',
        ),
        gui    = (
            'pluginsApi.list', 'pluginsApi.contributions', 'pluginsApi.install', 'pluginsApi.enable', 'pluginsApi.disable',
            'pluginsApi.pin', 'pluginsApi.uninstall', 'pluginsApi.render',
        ),
        tests  = ('test_plugins.py', 'test_plugin_examples.py', 'plugins.spec.ts'),
        policy = 'User only; installed disabled until every permission is granted; an update that asks for more is disabled again; handlers run in a separate process with only their input; report and body inputs follow the export redaction policy; three failures in a row disable a plugin',
        notes  = (
            ('mcp', 'not exposed: installing and running third-party code is the user\'s decision'),
            ('gui', 'Settings > Plugins; plugin formats in report Export, importers in Import HAR, renderers under a captured body'),
        ),
    ),
    Capability(
        name   = 'Plugin signatures',
        rest   = ('GET /plugins/publishers', 'POST /plugins/publishers', 'DELETE /plugins/publishers/{publisher_id}', 'GET /plugins/policy', 'PUT /plugins/policy'),
        gui    = ('pluginsApi.publishers', 'pluginsApi.addPublisher', 'pluginsApi.removePublisher', 'pluginsApi.policy', 'pluginsApi.setPolicy'),
        tests  = ('test_plugin_signing.py',),
        policy = 'User only; Ed25519 over the archive SHA-256 with a fixed context; a signature that no trusted key verifies is refused; with signatures required unsigned packages are refused; updates of a signed plugin must carry a signature from the same publisher',
        notes  = (
            ('mcp', 'not exposed: only the user decides which publishers to trust'),
            ('gui', 'Settings > Plugins > Trusted publishers; the signer on each plugin'),
        ),
    ),
    Capability(
        name   = 'Execution environments',
        rest   = (
            'GET /execution-environments', 'POST /execution-environments', 'PATCH /execution-environments/{environment_id}',
            'POST /execution-environments/{environment_id}/rotate', 'DELETE /execution-environments/{environment_id}',
        ),
        gui    = ('environmentsApi.list', 'environmentsApi.create', 'environmentsApi.update', 'environmentsApi.rotate', 'environmentsApi.remove'),
        tests  = ('test_execution_environments.py',),
        policy = 'User only; a token per environment shown once and stored as a hash; scans only for approved workspace; the worker checks workspace scope, the environment networks and leased engagement admission before every request; cancels and the emergency stop reach it',
        notes  = (
            ('mcp', 'not exposed: approving where scans run is a decision for the user alone'),
            ('gui', 'Settings > Execution environments; Where to run in the scan dialog'),
        ),
    ),
    Capability(
        name   = 'Workspace usage',
        rest   = ('GET /system/usage',),
        gui    = ('systemApi.usage',),
        tests  = ('test_usage.py',),
        policy = 'User only; counts and sizes over 1 to 365 days, nothing about targets or content',
        notes  = (
            ('mcp', 'not exposed: an overview of the whole workstation for its owner'),
            ('gui', 'Settings > Diagnostics > Usage'),
        ),
    ),
    Capability(
        name   = 'Plugin catalogs',
        rest   = (
            'GET /plugins/catalogs', 'POST /plugins/catalogs', 'POST /plugins/catalogs/{catalog_id}/refresh',
            'DELETE /plugins/catalogs/{catalog_id}', 'POST /plugins/catalogs/{catalog_id}/install',
        ),
        gui    = ('pluginsApi.catalogs', 'pluginsApi.addCatalog', 'pluginsApi.refreshCatalog', 'pluginsApi.removeCatalog', 'pluginsApi.installFromCatalog'),
        tests  = ('test_plugin_catalog.py',),
        policy = 'User only; no catalog by default; https catalogs and packages through the egress guard with size limits; a package is installed only when its SHA-256 is the one the catalog published, then waits for consent',
        notes  = (
            ('mcp', 'not exposed: installing third-party code is a decision for the user alone'),
            ('gui', 'Settings > Plugins > Catalogs'),
        ),
    ),
    Capability(
        name   = 'Intercept',
        rest   = (
            'GET /proxy/intercept',
            'PUT /proxy/intercept',
            'PUT /proxy/intercept/rules',
            'POST /proxy/intercept/rules/test',
            'POST /proxy/intercept/release',
            'GET /proxy/intercept/items/{item_id}',
            'POST /proxy/intercept/items/{item_id}/forward',
            'POST /proxy/intercept/items/{item_id}/drop',
        ),
        mcp    = (
            'intercept_get', 'intercept_update', 'intercept_list', 'intercept_get_item', 'intercept_forward',
            'intercept_drop', 'intercept_release_all', 'intercept_rules_get', 'intercept_rules_set',
            'intercept_rules_test', 'phantom://intercept/queue',
        ),
        gui    = (
            'interceptApi.state', 'interceptApi.update', 'interceptApi.item', 'interceptApi.forward',
            'interceptApi.drop', 'interceptApi.release', 'interceptApi.saveRules',
        ),
        tests  = ('test_proxy_intercept.py', 'test_proxy_intercept_rules.py', 'test_intercept_rules.py', 'test_mcp.py', 'test_mcp_redaction.py'),
        notes  = (('mcp', 'redacted, masked values restored on forward'), ('gui', 'rule tester not wired')),
    ),
    Capability(
        name   = 'Match and replace',
        rest   = ('GET /proxy/match-replace', 'PUT /proxy/match-replace', 'POST /proxy/match-replace/test'),
        mcp    = ('match_replace_get', 'match_replace_test'),
        gui    = ('matchReplaceApi.rules', 'matchReplaceApi.save', 'matchReplaceApi.test'),
        tests  = ('test_proxy_rewrite.py',),
        policy = 'Changing the rules is user only: they rewrite every message the browser sends and receives; agents read and test them',
        notes  = (
            ('mcp', 'read and test only; saving rules is for the user alone'),
            ('gui', 'Proxy > Settings > Match and replace'),
        ),
    ),
    Capability(
        name   = 'Out-of-band callbacks',
        rest   = ('GET /oob-status', 'PUT /oob-address', 'POST /oob-tokens', 'GET /oob-tokens', 'GET /oob-tokens/{token}', 'DELETE /oob-tokens/{token}'),
        mcp    = ('callback_create', 'callback_get'),
        gui    = ('oobApi.status', 'oobApi.setAddress', 'oobApi.mint', 'oobApi.list', 'oobApi.get', 'oobApi.forget'),
        tests  = ('test_oob.py',),
        policy = 'Needs an address the user sets; only minted tokens are recorded, in memory, with limits; agents make URLs and read what reached them',
        notes  = (
            ('mcp', 'the address, the list and forgetting are for the user'),
            ('gui', 'Proxy > Callbacks'),
        ),
    ),
    Capability(
        name   = 'Manual request workspace (replay)',
        rest   = ('POST /replay',),
        mcp    = ('flow_replay',),
        gui    = ('proxyApi.replay',),
        tests  = ('test_proxy_content.py', 'test_mcp.py', 'test_mcp_redaction.py'),
        policy = 'Scope-checked',
        notes  = (('mcp', 'redacted, `from_flow_id` restores masked values'),),
    ),
    Capability(
        name   = 'Repeater tabs (persistent workspace)',
        rest   = (
            'GET /repeater/tabs',
            'POST /repeater/tabs',
            'GET /repeater/tabs/{tab_id}',
            'PATCH /repeater/tabs/{tab_id}',
            'POST /repeater/tabs/{tab_id}/close',
            'POST /repeater/tabs/{tab_id}/reopen',
        ),
        mcp    = ('repeater_tab_list', 'repeater_tab_get', 'repeater_tab_create', 'repeater_tab_update'),
        gui    = (
            'repeaterApi.tabs', 'repeaterApi.create', 'repeaterApi.tab', 'repeaterApi.update',
            'repeaterApi.close', 'repeaterApi.reopen',
        ),
        tests  = ('test_repeater_tabs.py', 'test_mcp_repeater.py', 'repeater.spec.ts'),
        policy = 'Workspace-isolated; limits enforced on backend',
        notes  = (
            ('mcp', 'redacted; masked values restored on edit, placeholders refused; close and reopen through repeater_tab_update'),
            ('gui', 'Proxy > Repeater: tabs kept with the workspace, draft autosave, rename in place, settings and note popover, recently closed menu (Alt T, Alt W, Alt Shift T)'),
        ),
    ),
    Capability(
        name   = 'Repeater tab layout (reorder, duplicate, delete)',
        rest   = (
            'POST /repeater/tabs/reorder',
            'POST /repeater/tabs/{tab_id}/duplicate',
            'DELETE /repeater/tabs/{tab_id}',
        ),
        gui    = ('repeaterApi.reorder', 'repeaterApi.duplicate'),
        tests  = ('test_repeater_tabs.py', 'repeater.spec.ts'),
        policy = 'Workspace-isolated',
        notes  = (
            ('mcp', 'not exposed: arranging and deleting tabs is left to the user'),
            ('gui', 'drag tabs to reorder, duplicate from the tab menu; no delete: closed tabs are kept and the oldest dropped past 100'),
        ),
    ),
    Capability(
        name   = 'Repeater send and revision history',
        rest   = (
            'POST /repeater/tabs/{tab_id}/send',
            'POST /repeater/tabs/{tab_id}/cancel',
            'GET /repeater/tabs/{tab_id}/sends',
            'GET /repeater/tabs/{tab_id}/sends/{send_id}',
            'PATCH /repeater/tabs/{tab_id}/sends/{send_id}',
            'POST /repeater/tabs/{tab_id}/sends/{send_id}/restore',
        ),
        mcp    = ('repeater_send', 'repeater_sends_list', 'repeater_send_get'),
        gui    = (
            'repeaterApi.send', 'repeaterApi.cancel', 'repeaterApi.sends', 'repeaterApi.sendDetail',
            'repeaterApi.noteSend', 'repeaterApi.restore',
        ),
        tests  = ('test_repeater_send.py', 'test_repeater_history.py', 'test_mcp_repeater.py', 'repeater.spec.ts'),
        policy = 'Scope and Host header checked; upstream TLS policy; workstation guard for agents; bounded history',
        notes  = (
            ('mcp', 'redacted, bounded bodies; masked values restored; cancel, notes and restore are user actions'),
            ('gui', 'Send and Cancel (Esc), send history popover with notes, a past send shows its request and response, restore, compare with previous or latest'),
        ),
    ),
    Capability(
        name   = 'Comparer (persistent and saved comparisons)',
        rest   = (
            'GET /comparisons',
            'POST /comparisons',
            'GET /comparisons/working',
            'PUT /comparisons/working',
            'GET /comparisons/{comparison_id}',
            'PATCH /comparisons/{comparison_id}',
            'DELETE /comparisons/{comparison_id}',
        ),
        mcp    = ('comparison_list', 'comparison_get', 'comparison_create'),
        gui    = (
            'comparerApi.list', 'comparerApi.create', 'comparerApi.working', 'comparerApi.saveWorking',
            'comparerApi.get', 'comparerApi.update', 'comparerApi.remove',
        ),
        tests  = ('test_comparisons_api.py', 'test_comparisons_isolation.py', 'test_mcp_comparisons.py', 'comparer.spec.ts', 'comparerViews.spec.ts'),
        policy = 'Workspace-isolated; flows by reference (a deleted flow reads as missing); limits enforced on backend; diff computed in the interface',
        notes  = (
            ('mcp', 'redacted titles, notes and paths, actor agent; no bodies (read them with flow_get); change and delete are user actions'),
            ('gui', 'Proxy > Comparer: working comparison restored on reload, Split / Unified / Bytes views, N / P next and previous change, X swap, Save as panel, saved list in the sidebar with open, rename, pin, note and delete (confirmed)'),
        ),
    ),
    Capability(
        name   = 'Recon (what is known about a host)',
        rest   = (
            'GET /recon',
            'POST /recon',
            'GET /recon/{run_id}',
            'POST /recon/{run_id}/cancel',
            'DELETE /recon/{run_id}',
            'POST /recon/{run_id}/findings',
        ),
        mcp    = ('recon_start', 'recon_list', 'recon_get', 'recon_cancel', 'recon_finding'),
        gui    = ('reconApi.list', 'reconApi.start', 'reconApi.get', 'reconApi.cancel', 'reconApi.remove', 'reconApi.recordFinding'),
        tests  = ('test_recon.py', 'test_recon_readers.py', 'test_recon_libraries.py', 'recon.spec.ts'),
        policy = (
            'Only hosts in scope; public records first, then steps that send traffic, each admitted by scope, excluded networks, engagement rules and the emergency stop; '
            'an agent needs testing.execute and the user\'s approval like a scan; names found are proposals, not permission'
        ),
        notes  = (
            ('mcp', 'results redacted by policy, long lists cut to a limit; deleting a run is a user action'),
            ('gui', 'Recon page: one field, the steps while they run, then one page about the host; subdomains can be scanned together'),
        ),
    ),
    Capability(
        name   = 'Agent sandbox (external command-line tools)',
        mcp    = ('sandbox_tool', 'sandbox_run', 'sandbox_read', 'sandbox_write', 'sandbox_edit', 'sandbox_glob', 'sandbox_grep', 'sandbox_reset'),
        tests  = ('test_sandbox.py',),
        policy = (
            'One target per run, in scope (the workspace targets while the scope is off), admitted by excluded networks, the engagement rules, the emergency stop and, for an agent, '
            'the user\'s approval like a scan; options from an allowlist; shell commands get no network and need testing.execute; the file tools stay in the workspace and need testing.read, create or update'
        ),
        notes  = (('gui', 'not exposed: used through the agent'),),
    ),
    Capability(
        name   = 'Public pages and web search for the agent',
        mcp    = ('web_fetch', 'web_search'),
        tests  = ('test_web_tools.py',),
        policy = (
            'For reading, never for testing: the hosts of the targets and excluded ones are refused; https to public addresses only, checked on every redirect; an address or query with a credential is refused; '
            'off during the emergency stop; needs testing.execute and the user\'s approval; search needs PHANTOM_SEARCH_URL or PHANTOM_SEARCH_KEY'
        ),
        notes  = (('gui', 'not exposed: used through the agent'),),
    ),
    Capability(
        name   = 'Your agents',
        rest   = (
            'GET /team/agents', 'POST /team/agents', 'POST /team/agents/restore', 'PATCH /team/agents/{agent_id}', 'DELETE /team/agents/{agent_id}',
        ),
        gui    = (
            'teamApi.agents', 'teamApi.addAgent', 'teamApi.restore', 'teamApi.saveAgent', 'teamApi.removeAgent',
        ),
        tests  = ('test_called_agents.py',),
        policy = (
            'User-only: agents never create or change other agents. A called agent holds the least of its caller\'s grants, the ceiling of its duty and the access '
            'the user chose; approvals wait in the calling conversation, scope, engagement rules and the emergency stop hold as in a chat, and every call is audited'
        ),
        notes  = (('mcp', 'called from a conversation with agent_call'), ('gui', '@ in a conversation; Settings > AI & Agents > Agents')),
    ),
    Capability(
        name   = 'Observations (what recorded traffic shows)',
        rest   = ('GET /observations', 'POST /observations/finding', 'POST /observations/tokens'),
        mcp    = ('observation_list', 'observation_record', 'jwt_check'),
        gui    = (),
        tests  = ('test_observations.py',),
        policy = 'Reads recorded requests in scope and sends nothing; evidence is redacted for agents; a signing secret that was found is shown masked',
        notes  = (('gui', 'not in the interface since the Findings page was removed; REST and MCP only'),),
    ),
    Capability(
        name   = 'Access check (broken access control)',
        rest   = (
            'POST /access-checks/preview',
            'GET /access-checks',
            'POST /access-checks',
            'GET /access-checks/{check_id}',
            'PATCH /access-checks/{check_id}',
            'POST /access-checks/{check_id}/cancel',
            'POST /access-checks/{check_id}/rerun',
            'DELETE /access-checks/{check_id}',
            'POST /access-checks/{check_id}/rows/{row_id}/finding',
            'POST /access-checks/{check_id}/rows/{row_id}/expected',
            'DELETE /access-checks/{check_id}/rows/{row_id}/expected',
            'GET /access-expectations',
            'DELETE /access-expectations/{expectation_id}',
        ),
        mcp    = ('access_check_preview', 'access_check_run', 'access_check_list', 'access_check_get', 'access_check_cancel', 'access_check_finding'),
        gui    = (
            'accessApi.preview', 'accessApi.list', 'accessApi.create', 'accessApi.get', 'accessApi.update',
            'accessApi.cancel', 'accessApi.rerun', 'accessApi.remove', 'accessApi.recordFinding',
            'accessApi.markExpected', 'accessApi.clearExpected', 'accessApi.expectations', 'accessApi.forgetExpectation',
        ),
        tests  = ('test_access_check.py', 'test_access_judge.py', 'test_access_isolation.py', 'test_mcp_access.py', 'access.spec.ts'),
        policy = (
            'Sends traffic, so it needs testing.execute and passes scope, engagement rules, agent quotas and the emergency stop per request; '
            'safe methods only unless the user opts into unsafe ones; accounts are the user\'s session profiles, never created or changed by an agent; '
            'secrets masked as elsewhere'
        ),
        notes  = (
            ('mcp', 'agents run and read checks; unsafe methods are refused for agents; findings and expectations as the user; results redacted by policy'),
            ('gui', 'From a History selection or filter, Repeater\'s menu, and its own tool in the Proxy sidebar next to Intruder: a matrix of requests by account with Same data / Different / Refused / Failed, a cell opens both answers in the Comparer, a row records a finding, rows can be marked expected, and runs can be run again'),
        ),
    ),
    Capability(
        name   = 'Signature validation',
        rest   = ('POST /signatures/validate',),
        mcp    = ('signature_validate',),
        gui    = ('signaturesApi.validate',),
        tests  = ('test_api.py', 'test_mcp.py'),
    ),
    Capability(
        name   = 'Signature library',
        rest   = (
            'GET /signatures',
            'GET /signatures/page',
            'POST /signatures',
            'POST /signatures/import',
            'POST /signatures/bulk',
            'GET /signatures/{signature_pk}',
            'PATCH /signatures/{signature_pk}',
            'DELETE /signatures/{signature_pk}',
            'GET /signatures/{signature_pk}/revisions',
            'POST /signatures/{signature_pk}/revisions/{revision_id}/restore',
        ),
        mcp    = ('signature_list', 'signature_get', 'signature_create', 'signature_update', 'signature_set_active', 'signature_delete'),
        gui    = ('signaturesApi.list', 'signaturesApi.page', 'signaturesApi.get', 'signaturesApi.create', 'signaturesApi.update', 'signaturesApi.remove', 'signaturesApi.revisions', 'signaturesApi.restoreRevision', 'signaturesApi.importNuclei', 'signaturesApi.bulk'),
        tests  = ('test_api.py', 'test_mcp.py', 'test_signature_revisions.py', 'test_signature_fields.py', 'test_nuclei_import.py'),
        policy = 'Built-ins read-only',
        notes  = (('mcp', 'history, restore, the import of Nuclei templates and changes to many signatures at once are in the interface; agents edit through signature_update, which keeps the replaced template too'),),
    ),
    Capability(
        name   = 'Template repositories',
        rest   = (
            'GET /template-repositories',
            'POST /template-repositories',
            'POST /template-repositories/{repository_id}/check',
            'GET /template-repositories/{repository_id}/review',
            'POST /template-repositories/{repository_id}/approve',
            'POST /template-repositories/{repository_id}/discard',
            'DELETE /template-repositories/{repository_id}',
        ),
        gui    = ('repositoriesApi.list', 'repositoriesApi.add', 'repositoriesApi.check', 'repositoriesApi.review', 'repositoriesApi.approve', 'repositoriesApi.discard', 'repositoriesApi.remove'),
        tests  = ('test_template_repositories.py',),
        policy = 'User only; HTTPS, no redirects, at most 5 MB; pinned by SHA-256; updates installed only after review of that exact digest; templates compiled as YAML, never run as code',
        notes  = (('mcp', 'not exposed: installing detection content is for the user'),),
    ),
    Capability(
        name   = 'Code sources',
        rest   = (
            'GET /code-sources',
            'POST /code-sources',
            'POST /code-sources/{source_id}/check',
            'DELETE /code-sources/{source_id}',
        ),
        gui    = ('codeSourcesApi.list', 'codeSourcesApi.add', 'codeSourcesApi.check', 'codeSourcesApi.remove'),
        tests  = ('test_code_source.py', 'test_git_source.py', 'test_source_check.py'),
        policy = 'User only; HTTPS only; a credential is encrypted with the configuration key and sent as an HTTP header, never on the command line or in the URL; cloned bare, no working tree, nothing of the repository is ever run',
        notes  = (('mcp', 'not exposed, like the rest of finding import: checking source code is a user action'),),
    ),
    Capability(
        name   = 'Workspace data policy',
        rest   = ('GET /workspace/data-policy', 'PUT /workspace/data-policy'),
        gui    = ('workspaceApi.dataPolicy', 'workspaceApi.setDataPolicy'),
        tests  = ('test_data_policy.py',),
        policy = 'Changing it is user only; annotated flows and finding evidence are never pruned; secure deletion overwrites stored contents before removal',
        notes  = (('mcp', 'not exposed: retention and deletion are for the user'),),
    ),
    Capability(
        name   = 'Scan job lifecycle',
        rest   = (
            'GET /engines',
            'GET /scans',
            'POST /scans',
            'GET /scans/{scan_id}',
            'POST /scans/{scan_id}/cancel',
            'DELETE /scans/{scan_id}',
            'GET /scans/{scan_id}/compare',
            'POST /scans/{scan_id}/pause',
            'POST /scans/{scan_id}/resume',
            'PUT /scans/{scan_id}/session',
            'POST /scans/{scan_id}/rerun',
            'GET /scans/{scan_id}/diagnostics',
            'GET /scans/{scan_id}/traffic',
            'GET /scans/{scan_id}/traffic/page',
            'GET /scan-schedules',
            'POST /scan-schedules',
            'PATCH /scan-schedules/{schedule_id}',
            'POST /scan-schedules/{schedule_id}/run',
            'DELETE /scan-schedules/{schedule_id}',
            'GET /scan-retention',
            'PUT /scan-retention',
            'GET /scan-defaults',
            'PUT /scan-defaults',
        ),
        mcp    = (
            'engine_list', 'scan_list', 'scan_start', 'scan_get', 'scan_logs', 'scan_pause', 'scan_resume', 'scan_cancel', 'scan_delete',
            'phantom://scan/{scan_id}',
        ),
        gui    = ('scansApi.engines', 'scansApi.list', 'scansApi.get', 'scansApi.create', 'scansApi.pause', 'scansApi.resume', 'scansApi.setSession', 'scansApi.cancel', 'scansApi.remove', 'scansApi.traffic', 'scansApi.pageRequests', 'scansApi.compare', 'scansApi.rerun', 'scansApi.schedules', 'scansApi.createSchedule', 'scansApi.updateSchedule', 'scansApi.runSchedule', 'scansApi.deleteSchedule', 'scansApi.retention', 'scansApi.setRetention', 'scansApi.defaults', 'scansApi.setDefaults', 'link:PScanHero:/scans/{}/diagnostics'),
        tests  = ('test_lifecycle_e2e.py', 'test_engines.py', 'test_mcp.py', 'test_scan_compare.py', 'test_scan_benchmark.py', 'test_scan_schedules.py', 'test_scan_retention.py', 'test_scan_pause.py', 'test_scan_new_session.py', 'test_scan_accounts.py', 'test_scan_defaults.py', 'test_scan_traffic.py', 'test_recon_archive_seed.py', 'scanSite.spec.ts'),
        policy = 'Scope-checked',
        notes  = (('mcp', 'headers and logs redacted; comparing, re-running, changing the session of a running scan, diagnostics, live traffic and schedules are in the interface (scan_start re-runs through the same checks; agents never set up repeated testing)'),),
    ),
    Capability(
        name   = 'Autopilot (run a whole assessment from a goal)',
        rest   = (
            'GET /autopilot-runs',
            'POST /autopilot-runs',
            'GET /autopilot-runs/{run_id}',
            'POST /autopilot-runs/{run_id}/goal',
            'POST /autopilot-runs/{run_id}/pause',
            'POST /autopilot-runs/{run_id}/resume',
            'POST /autopilot-runs/{run_id}/stop',
            'DELETE /autopilot-runs/{run_id}',
        ),
        mcp    = (
            'autopilot_start', 'autopilot_list', 'autopilot_get', 'autopilot_redirect', 'autopilot_pause', 'autopilot_resume', 'autopilot_stop', 'autopilot_delete',
        ),
        gui    = ('autopilotApi.list', 'autopilotApi.start', 'autopilotApi.get', 'autopilotApi.redirect', 'autopilotApi.pause', 'autopilotApi.resume', 'autopilotApi.stop', 'autopilotApi.remove'),
        tests  = ('test_autopilot.py', 'test_autopilot_e2e.py'),
        policy = 'Scope-checked; runs through the same engagement gate as a scan',
    ),
    Capability(
        name   = 'Operation plan (an executable graph of objectives for an engagement)',
        rest   = (
            'GET /operation-plans',
            'POST /operation-plans',
            'GET /operation-plans/{plan_id}',
            'PUT /operation-plans/{plan_id}',
            'GET /operation-plans/playbooks',
            'POST /operation-plans/from-playbook',
            'POST /operation-plans/from-sinks',
            'POST /operation-plans/from-findings',
            'GET /operation-plans/{plan_id}/frontier',
            'POST /operation-plans/{plan_id}/dispatch',
            'GET /operation-plans/{plan_id}/attack-paths',
            'GET /operation-plans/{plan_id}/progress',
            'GET /operation-plans/{plan_id}/capacity',
            'GET /operation-plans/{plan_id}/coverage',
            'PUT /operation-plans/{plan_id}/objectives/{obj_key}',
            'POST /operation-plans/{plan_id}/facts',
            'POST /operation-plans/{plan_id}/facts/{fact_key}/revoke',
        ),
        mcp    = (
            'plan_playbooks', 'plan_from_playbook', 'plan_from_sinks', 'plan_from_findings', 'plan_commit', 'plan_replan', 'plan_list', 'plan_get', 'plan_frontier', 'plan_dispatch', 'plan_attack_paths', 'plan_capacity', 'plan_progress', 'plan_coverage', 'plan_advance', 'plan_record_fact', 'plan_revoke_fact',
        ),
        gui    = ('plansApi.list', 'plansApi.get', 'plansApi.frontier', 'plansApi.progress', 'plansApi.attackPaths'),
        tests  = ('test_plan_api.py', 'test_plan_tools.py', 'test_plan_service.py', 'test_plan_graph.py', 'test_plan_paths.py', 'test_plan_killchain.py', 'test_plan_playbooks.py', 'test_plan_progress.py', 'test_plan_budget.py', 'test_plan_dispatcher.py', 'test_plan_executors.py', 'test_plan_bridge.py'),
        policy = 'Scope-checked; every objective runs inside the engagement rules, like any other work',
        status = 'available',
    ),
    Capability(
        name   = 'Scan research (hypotheses a model tests during a scan)',
        mcp    = ('scan_research', 'scan_steer'),
        rest   = (
            'GET /scan-research-model',
            'PUT /scan-research-model',
            'GET /scans/{scan_id}/research',
            'POST /scans/{scan_id}/research/messages',
            'PATCH /scans/{scan_id}/research/hypotheses/{hypothesis_id}',
            'POST /scans/{scan_id}/research/hypotheses/{hypothesis_id}/answer',
        ),
        gui    = ('researchApi.model', 'researchApi.setModel', 'researchApi.get', 'researchApi.say', 'researchApi.change', 'researchApi.answer'),
        tests  = ('test_scan_research.py', 'scanResearch.spec.ts'),
        policy = 'Scope, engagement rules and limits on every request; a method that changes data waits for a yes',
        notes  = (('gui', 'Research tab of a scan; the model is chosen in New scan and required while one is connected'), ('mcp', 'reads and steers under testing grants; the model, answers and approvals are the user\'s')),
    ),
    Capability(
        name   = 'Notifications',
        rest   = (
            'GET /notifications',
            'GET /notifications/unread-count',
            'POST /notifications/read',
            'GET /notifications/quiet',
            'PUT /notifications/quiet',
        ),
        gui    = ('notificationsApi.list', 'notificationsApi.unreadCount', 'notificationsApi.markRead', 'notificationsApi.quiet', 'notificationsApi.setQuiet'),
        tests  = ('test_notifications.py',),
        policy = 'User only; agents refused; repeats within an hour fold into one; held during quiet hours; read kept 30 days, unread 90',
        notes  = (('mcp', 'not exposed: notifications are for the user'),),
    ),
    Capability(
        name   = 'Sample lab workspace',
        rest   = ('POST /workspace/sample',),
        gui    = ('workspaceApi.sample',),
        tests  = ('test_sample_data.py',),
        policy = 'User only; scope on lab.localhost and 127.0.0.1 only; built through the normal services, named as sample data, deleted with the workspace; once per workstation (409 after)',
        notes  = (
            ('mcp', 'not exposed: onboarding is the user\'s'),
            ('gui', 'no page: made through the API'),
        ),
    ),
    Capability(
        name   = 'Regression gate',
        rest   = ('GET /findings/gate',),
        gui    = (),
        tests  = ('test_regression_gate.py',),
        policy = 'Read only; reopened findings, open findings at or above fail_on and, when asked, overdue ones fail it; accepted risks, suspected and closed findings never do',
        notes  = (
            ('gui', 'not shown: it is the interface for pipelines (docs/guides/ci.md); the findings page shows the same states'),
            ('mcp', 'agents read findings with their states directly'),
        ),
    ),
    Capability(
        name   = 'Issue trackers',
        rest   = (
            'GET /trackers',
            'POST /trackers',
            'DELETE /trackers/{tracker_id}',
            'GET /findings/{finding_id}/tickets',
            'GET /findings/{finding_id}/tickets/draft',
            'POST /findings/{finding_id}/tickets',
            'POST /findings/{finding_id}/tickets/{ticket_id}/sync',
        ),
        gui    = (
            'trackersApi.list', 'trackersApi.create', 'trackersApi.remove', 'trackersApi.tickets',
            'trackersApi.draft', 'trackersApi.createTicket', 'trackersApi.sync',
        ),
        tests  = ('test_trackers.py',),
        policy = 'User only; GitHub, GitLab, Jira and Linear; tokens encrypted, never returned; a ticket is drafted masked, created only on confirm and masked again when sent; GitHub and GitLab state synced on request; a tracker never changes the finding',
        notes  = (
            ('mcp', 'not exposed: a ticket leaves the machine, which is the user\'s decision'),
            ('gui', 'Settings > Integrations > Issue trackers; the tickets of a finding have no page'),
        ),
    ),
    Capability(
        name   = 'Slack and Linear',
        rest   = (
            'GET /integrations',
            'PUT /integrations/slack',
            'PUT /integrations/linear',
            'PATCH /integrations/{kind}',
            'DELETE /integrations/{kind}',
            'POST /integrations/{kind}/test',
            'GET /integrations/{kind}/setup',
            'GET /integrations/{kind}/places',
            'GET /integrations/{kind}/questions',
            'GET /integrations/linear/issues/draft',
            'POST /integrations/linear/issues',
        ),
        gui    = (
            'integrationsApi.list', 'integrationsApi.connectSlack', 'integrationsApi.connectLinear', 'integrationsApi.update',
            'integrationsApi.disconnect', 'integrationsApi.test', 'integrationsApi.places', 'integrationsApi.questions',
            'integrationsApi.draftIssue', 'integrationsApi.createIssue', 'integrationsApi.setup',
        ),
        tests  = ('test_integrations.py',),
        policy = 'User only; off until connected and channels or teams are named; tokens encrypted, never returned; questions are untrusted and can only read findings, targets and scans; answers masked; every question stored and audited; an issue is created only from a reviewed draft',
        notes  = (('mcp', 'not exposed: what is said there leaves the machine, which is the user\'s decision'),),
    ),
    Capability(
        name   = 'Executive summary',
        rest   = ('GET /workspace/executive-summary', 'GET /workspace/executive-summary/export'),
        gui    = ('workspaceApi.executiveSummary', 'link:PWorkspaceExecutive:/workspace/executive-summary/export'),
        tests  = ('test_executive_summary.py', 'executive.spec.ts'),
        policy = 'Computed from the workspace\'s records when asked (open risk, twelve-week trend, remediation, coverage, scope); nothing estimated or stored',
        notes  = (('mcp', 'not exposed as a tool: agents read the same findings, targets and scans directly'),),
    ),
    Capability(
        name   = 'Remediation and risk acceptance',
        rest   = ('POST /findings/{finding_id}/risk-acceptance', 'DELETE /findings/{finding_id}/risk-acceptance'),
        gui    = ('findingsApi.acceptRisk', 'findingsApi.revokeRisk'),
        tests  = ('test_finding_remediation.py',),
        policy = 'Due dates follow severity when a finding is validated or reported and can be changed; a risk acceptance needs a reason, an approver and an expiry within a year, is user only and is recorded in the history',
        notes  = (('mcp', 'agents read remediation_due, overdue and risk_accepted on findings; accepting or revoking a risk is the user\'s decision'),),
    ),
    Capability(
        name   = 'CVE library',
        rest   = ('GET /cves', 'GET /cves/library', 'POST /cves/library'),
        gui    = ('cvesApi.search', 'cvesApi.status', 'cvesApi.update'),
        tests  = ('test_cve_library.py',),
        policy = 'A local copy of CISA KEV and EPSS, read offline; only the user updates it, and a failed update leaves it unchanged',
        notes  = (('mcp', 'not exposed: agents read the finding'),),
    ),
    Capability(
        name   = 'New CVEs',
        rest   = ('GET /cves/recent',),
        mcp    = ('cve_recent',),
        gui    = ('cvesApi.recent',),
        tests  = ('test_cve_recent.py',),
        policy = 'Read from the CVE library, which only the user updates; NVD is asked for dates only and the inventory is compared on this machine',
    ),
    Capability(
        name   = 'CVE enrichment',
        rest   = ('GET /findings/{finding_id}/cve',),
        gui    = ('findingsApi.cve',),
        tests  = ('test_cve_enrichment.py',),
        policy = 'Only for the CVE a finding names; shown beside its own score, never replacing it; fetching is user only, cached a day',
        notes  = (('mcp', 'not exposed: agents read the finding'),),
    ),
    Capability(
        name   = 'Findings and evidence',
        rest   = (
            'GET /findings',
            'POST /findings',
            'GET /findings/{finding_id}',
            'PATCH /findings/{finding_id}',
            'DELETE /findings/{finding_id}',
            'POST /findings/batch',
            'GET /findings/{finding_id}/history',
            'GET /findings/duplicates',
            'POST /findings/{finding_id}/merge',
            'POST /findings/{finding_id}/split',
            'GET /findings/export',
            'GET /findings/export/review',
            'POST /findings/import',
            'POST /findings/source',
            'POST /findings/versions',
            'GET /findings/{finding_id}/requests',
            'POST /findings/{finding_id}/requests',
            'DELETE /findings/{finding_id}/requests/{flow_id}',
            'POST /findings/{finding_id}/retest',
            'GET /findings/{finding_id}/bundle',
        ),
        mcp    = (
            'finding_list', 'finding_get', 'finding_create', 'finding_update', 'finding_batch_update', 'finding_history', 'finding_duplicates', 'finding_request_link', 'finding_delete',
            'phantom://findings',
        ),
        gui    = ('findingsApi.list', 'findingsApi.create', 'findingsApi.update', 'findingsApi.remove', 'findingsApi.batch', 'findingsApi.history', 'findingsApi.duplicates', 'findingsApi.merge', 'findingsApi.split', 'findingsApi.checkVersions', 'findingsApi.checkSource', 'findingsApi.requests', 'findingsApi.linkRequest', 'findingsApi.unlinkRequest', 'findingsApi.retest', 'link:PFindingRequests:/findings/{}/bundle'),
        tests  = ('test_api.py', 'test_mcp.py', 'test_mcp_redaction.py', 'test_finding_scoring.py', 'test_cvss.py', 'test_finding_history.py', 'test_finding_assignment.py', 'test_finding_duplicates.py', 'test_finding_transfer.py', 'test_source_check.py', 'test_version_check.py', 'test_finding_normalization.py', 'test_finding_requests.py', 'test_finding_retest.py', 'test_evidence_provenance.py', 'test_finding_bundle.py', 'test_dependency_check.py', 'test_sbom.py', 'test_sbom_check.py'),
        notes  = (('mcp', 'evidence and PoC redacted; duplicate candidates readable, merge and split are user decisions; import and export are user actions; agents link requests, the interface lists and unlinks them; retest is a user action, agents replay the request'), ('gui', "CVSS row with a v3.1 metric picker; findings are read on their target, in a scan and in the Overview; checking versions or source code has a button on the target's page (Check source code\u2026), with a dry-run preview for source code; bulk import, export and the duplicates list are REST and MCP only")),
    ),
    Capability(
        name     = 'Live updates',
        rest     = ('WS /ws',),
        protocol = ('subscriptions/listen',),
        gui      = ('link:realtime:/ws',),
        tests    = ('test_api.py', 'test_mcp_resources.py'),
        policy   = 'Same event bus; notifications carry URIs only',
        notes    = (('mcp', 'resource updates for 2026-07-28 clients; older clients poll resources'),),
    ),
    Capability(
        name   = 'Redaction policies (MCP, export)',
        rest   = ('GET /settings/redaction', 'PUT /settings/redaction'),
        gui    = ('settingsApi.redaction', 'settingsApi.saveRedaction'),
        tests  = ('test_redaction_settings.py', 'test_mcp_redaction.py', 'test_redaction.py', 'test_body_export.py'),
        policy = 'User only; refused for MCP',
        notes  = (
            ('mcp', 'deliberately absent: agents cannot widen their own access'),
            ('gui', 'Settings > Privacy; the download menu follows the export policy'),
        ),
    ),
    Capability(
        name   = 'MCP tokens (local personal access tokens)',
        rest   = (
            'GET /connections/tokens',
            'POST /connections/tokens',
            'GET /connections/tokens/{token_id}',
            'PATCH /connections/tokens/{token_id}',
            'POST /connections/tokens/{token_id}/rotate',
            'POST /connections/tokens/{token_id}/revoke',
        ),
        gui    = (
            'connectionsApi.tokens', 'connectionsApi.createToken', 'connectionsApi.token',
            'connectionsApi.updateToken', 'connectionsApi.rotateToken', 'connectionsApi.revokeToken',
        ),
        tests  = ('test_agent_tokens.py', 'test_agent_token_format.py', 'test_mcp_streams.py', 'test_mcp_auth.py', 'connections.spec.ts'),
        policy = 'User only: refused with Authorization or MCP headers and inside agent calls; plaintext shown once',
        notes  = (
            ('mcp', 'deliberately absent: an agent can never mint, widen, extend or revoke a token'),
            ('gui', 'Settings > AI & Agents > Add connection > Bridge: client, name, grants, expiry; token shown once with the numbered setup of the client; rotate and revoke from the Connections row'),
        ),
    ),
    Capability(
        name   = 'Agent registry (external agents)',
        rest   = (
            'GET /connections/agents',
            'GET /connections/agents/{agent_id}',
            'PATCH /connections/agents/{agent_id}',
            'POST /connections/agents/{agent_id}/disconnect',
        ),
        gui    = ('connectionsApi.agents', 'connectionsApi.agent', 'connectionsApi.renameAgent', 'connectionsApi.disconnectAgent'),
        tests  = ('test_mcp_auth.py', 'test_mcp_streams.py'),
        policy = 'User only; identity assigned by the backend per token and client name, never from client claims',
        notes  = (
            ('mcp', 'deliberately absent: agents are registered by authenticating, not by tools'),
            ('gui', 'Settings > AI & Agents > Connections: one row per provider or Bridge connection, status from real activity, disconnect'),
        ),
    ),
    Capability(
        name   = 'Agent permissions, activity and connection status',
        rest   = ('GET /connections/permissions', 'GET /connections/activity', 'GET /connections/status'),
        gui    = ('connectionsApi.permissions', 'connectionsApi.activity', 'connectionsApi.status'),
        tests  = ('test_agent_permissions.py', 'test_mcp_auth.py', 'connections.spec.ts'),
        policy = 'Every MCP tool and resource declares requires=(resource, action); audit rows never hold arguments or content',
        notes  = (
            ('mcp', 'enforced on every tool and resource (Requires column below); not readable by agents'),
            ('gui', 'Settings > AI & Agents > Overview (state, next steps, dev mode banner), Access (grant matrix, hard rules), Activity (filtered audit timeline)'),
        ),
    ),
    *BRIDGE,
    *PROVIDERS,
    *BOUNTY,
    *FILES,
    *SKILLS,
    Capability(
        name   = 'Payload collections',
        rest   = payload_routes(
            'GET /collections',
            'POST /collections',
            'GET /categories',
            'GET /collections/{collection_id}',
            'PATCH /collections/{collection_id}',
            'DELETE /collections/{collection_id}',
            'POST /collections/{collection_id}/duplicate',
            'POST /collections/{collection_id}/archive',
            'POST /collections/{collection_id}/restore',
        ),
        mcp    = (
            'payload_collection_list', 'payload_collection_get', 'payload_categories', 'payload_collection_create',
            'payload_collection_update', 'payload_collection_duplicate', 'payload_collection_archive',
            'payload_collection_delete',
        ),
        gui    = (
            'payloadsApi.collections', 'payloadsApi.create', 'payloadsApi.createGlobal', 'payloadsApi.categories',
            'payloadsApi.update', 'payloadsApi.duplicate', 'payloadsApi.archive', 'payloadsApi.restore',
            'payloadsApi.remove',
        ),
        tests  = ('test_payload_api.py', 'test_payload_isolation.py', 'test_mcp_payloads.py'),
        policy = 'Workspace-isolated; global reachable everywhere',
        notes  = (('gui', 'Payloads page: sidebar, inline create, rename, duplicate, archive, delete'),),
    ),
    Capability(
        name   = 'Payload items',
        rest   = payload_routes(
            'GET /collections/{collection_id}/items',
            'POST /collections/{collection_id}/items',
            'PATCH /collections/{collection_id}/items',
            'POST /collections/{collection_id}/items/delete',
            'POST /collections/{collection_id}/items/normalize',
            'PATCH /collections/{collection_id}/items/{item_id}',
            'DELETE /collections/{collection_id}/items/{item_id}',
        ),
        mcp    = (
            'payload_items_list', 'payload_items_append', 'payload_items_update', 'payload_items_delete',
            'payload_items_normalize',
        ),
        gui    = (
            'payloadsApi.items', 'payloadsApi.append', 'payloadsApi.editItem', 'payloadsApi.removeItems',
            'payloadsApi.normalize',
        ),
        tests  = ('test_payload_api.py', 'test_payload_isolation.py', 'test_payload_parsing.py', 'test_mcp_payloads.py', 'payloads.spec.ts'),
        policy = 'Stored as given; MCP redacted by policy',
        notes  = (
            ('mcp', 'redacted, captured selections masked whole'),
            ('gui', 'virtualized list, bulk actions, inline edit; Add to payloads in every message viewer'),
        ),
    ),
    Capability(
        name   = 'Payload import and export',
        rest   = payload_routes(
            'POST /import/preview',
            'POST /collections/{collection_id}/import',
            'GET /collections/{collection_id}/export',
        ),
        mcp    = ('payload_import_preview', 'payload_import', 'payload_export'),
        gui    = ('payloadsApi.preview', 'payloadsApi.importItems', 'link:payloads:/payloads/collections/{}/export'),
        tests  = ('test_payload_transfer.py', 'test_payload_parsing.py', 'test_mcp_payloads.py', 'payloads.spec.ts'),
        policy = 'Size limits enforced on backend',
        notes  = (('mcp', 'export redacted'), ('gui', 'import panel with live preview; export menu')),
    ),
    Capability(
        name   = 'Research tags',
        rest   = (
            'GET /tags',
            'POST /tags',
            'PATCH /tags/{tag_id}',
            'DELETE /tags/{tag_id}',
        ),
        mcp    = ('tag_list', 'tag_create', 'tag_update', 'tag_delete'),
        gui    = ('annotationsApi.tags', 'annotationsApi.createTag', 'annotationsApi.updateTag', 'annotationsApi.deleteTag'),
        tests  = ('test_annotation_tags.py', 'test_mcp_annotations.py', 'annotations.spec.ts'),
        policy = 'Workspace-isolated; limits enforced on backend',
        notes  = (('gui', 'create from the tag popover; rename, recolour and delete in the tag manager'),),
    ),
    Capability(
        name   = 'Annotations (bookmarks, notes, tags on flows, targets, findings, assets)',
        rest   = (
            'GET /annotations',
            'GET /annotations/{kind}/{object_id}',
            'PUT /annotations/{kind}/{object_id}',
            'POST /annotations/batch',
        ),
        mcp    = ('annotation_get', 'annotation_set', 'annotation_batch'),
        gui    = ('annotationsApi.list', 'annotationsApi.byTag', 'annotationsApi.set', 'annotationsApi.batch'),
        tests  = (
            'test_annotation_api.py', 'test_annotation_batch.py', 'test_annotation_cascade.py',
            'test_mcp_annotations.py', 'annotationObjects.spec.ts', 'tagPage.spec.ts',
        ),
        policy = 'Workspace-isolated; actor recorded; deleted with their object',
        notes  = (
            ('mcp', 'notes redacted by policy'),
            ('gui', 'History: star column, tag chips, B and T, row menu, batch on multi-select, note in the request panel; bookmark, tags and note on target and finding pages; a tag page lists every request, target and finding with the tag'),
        ),
    ),
    Capability(
        name   = 'Saved views and server-side history filters',
        rest   = (
            'GET /views',
            'POST /views',
            'PATCH /views/{view_id}',
            'DELETE /views/{view_id}',
        ),
        mcp    = ('view_list', 'view_create', 'view_update', 'view_delete'),
        gui    = ('annotationsApi.views', 'annotationsApi.createView', 'annotationsApi.updateView', 'annotationsApi.deleteView', 'proxyApi.flows'),
        tests  = (
            'test_saved_views.py', 'test_history_filters.py', 'test_mcp_annotations.py',
            'annotations.spec.ts',
        ),
        policy = 'Versioned query validated and evaluated on backend',
        notes  = (
            ('mcp', 'flow_list takes tag, bookmarked, view_id'),
            ('gui', 'History filters run on the backend; Bookmarked and pinned views in the sidebar; Save view'),
        ),
    ),
    Capability(
        name   = 'Research notes (Markdown notebook, templates, search)',
        rest   = (
            'GET /notes',
            'POST /notes',
            'GET /notes/templates',
            'GET /notes/{note_id}',
            'PATCH /notes/{note_id}',
            'POST /notes/{note_id}/archive',
            'POST /notes/{note_id}/restore',
            'DELETE /notes/{note_id}',
        ),
        mcp    = ('note_list', 'note_get', 'note_create', 'note_update', 'note_templates'),
        gui    = (
            'notesApi.list', 'notesApi.create', 'notesApi.templates', 'notesApi.get', 'notesApi.update',
            'notesApi.archive', 'notesApi.restore', 'notesApi.remove',
        ),
        tests  = (
            'test_notes_api.py', 'test_notes_search.py', 'test_mcp_notes.py', 'notes.spec.ts',
        ),
        policy = 'Workspace-isolated; actor recorded; limits enforced on backend',
        notes  = (
            ('mcp', 'redacted by policy, placeholders refused, append for journals; archive and delete are user actions'),
            ('gui', 'Notes: sidebar search and filters, templates, autosaving editor with [[ links, safe preview, tags, pin, archive'),
        ),
    ),
    Capability(
        name   = 'Note revisions',
        rest   = (
            'GET /notes/{note_id}/revisions',
            'GET /notes/{note_id}/revisions/{revision_id}',
            'POST /notes/{note_id}/revisions/{revision_id}/restore',
        ),
        gui    = ('notesApi.revisions', 'notesApi.revision', 'notesApi.restoreRevision'),
        tests  = ('test_notes_revisions.py',),
        policy = 'Autosaves coalesced; bounded history',
        notes  = (
            ('mcp', 'not exposed: restoring history is left to the user'),
            ('gui', 'side panel history with a line diff against the current text and restore'),
        ),
    ),
    Capability(
        name   = 'Note folders',
        rest   = (
            'GET /notes/folders',
            'POST /notes/folders',
            'PATCH /notes/folders/{folder_id}',
            'DELETE /notes/folders/{folder_id}',
        ),
        mcp    = ('note_folder_list',),
        gui    = ('notesApi.folders', 'notesApi.createFolder', 'notesApi.updateFolder', 'notesApi.removeFolder'),
        tests  = ('test_notes_folders.py', 'test_mcp_notes.py', 'notes.spec.ts'),
        policy = 'Workspace-isolated; deleting a folder keeps its notes',
        notes  = (
            ('mcp', 'read-only; agents file notes with folder_id'),
            ('gui', 'folder tree: create, rename, delete in place, drag notes and folders to move'),
        ),
    ),
    Capability(
        name   = 'Note references, backlinks and graph',
        rest   = ('GET /notes/backlinks', 'GET /notes/graph'),
        mcp    = ('note_backlinks', 'note_graph'),
        gui    = ('notesApi.backlinks', 'notesApi.graph'),
        tests  = ('test_notes_links.py', 'test_mcp_notes.py', 'notes.spec.ts'),
        policy = 'Resolved on read, never copied; missing objects flagged',
        notes  = (
            ('mcp', 'labels redacted by policy'),
            ('gui', 'reference chips (missing shown), backlinks in the note and on target, finding and request panels; graph view with kind filter, search and focus'),
        ),
    ),
    Capability(
        name   = 'Note export (portable Markdown)',
        rest   = ('GET /notes/export', 'GET /notes/{note_id}/export', 'GET /notes/export/review'),
        gui    = ('link:useNoteExport:/notes/export', 'link:useNoteExport:/notes/{}/export', 'link:useNoteExport:/notes/export/review'),
        tests  = ('test_notes_export.py',),
        policy = 'Export redaction policy; portable mode drops references and ids',
        notes  = (
            ('mcp', 'not exposed: exports are downloads for the user'),
            ('gui', 'side panel export, masked always, as written when the policy allows, probed first'),
        ),
    ),
    Capability(
        name   = 'Asset inventory (typed assets, review, custom fields, notes)',
        rest   = (
            'GET /assets',
            'GET /assets/counts',
            'POST /assets',
            'POST /assets/review',
            'GET /assets/{asset_id}',
            'GET /assets/{asset_id}/observations',
            'PATCH /assets/{asset_id}',
            'DELETE /assets/{asset_id}',
        ),
        mcp    = ('asset_list', 'asset_search', 'asset_get', 'asset_create', 'phantom://assets'),
        gui    = ('assetsApi.list', 'assetsApi.counts', 'assetsApi.get', 'assetsApi.review', 'assetsApi.update', 'assetsApi.remove'),
        tests  = ('test_assets_api.py', 'test_assets_keys.py', 'test_assets_isolation.py', 'test_mcp_assets.py'),
        policy = 'Workspace-isolated; discovery never implies permission: review is user-only, scope computed from the workspace; deletion user-only',
        notes  = (
            ('mcp', 'redacted values, keys, attributes and details; agents propose (discovered, actor agent) and annotate; review, fields and delete refused'),
            ('gui', 'Assets page: review, scope and type filters with counts, search, sort, bulk review, row menus, inspector with sources, attributes, relations, observations and history'),
        ),
    ),
    Capability(
        name   = 'Asset sync from research data (flows, targets, scans, findings)',
        rest   = ('POST /assets/sync', 'POST /assets/rebuild'),
        mcp    = ('asset_sync',),
        gui    = ('assetsApi.sync',),
        tests  = ('test_assets_sync.py', 'test_assets_fingerprints.py', 'test_mcp_assets.py'),
        policy = 'Stored data only, no network discovery; incremental watermark; idempotent; off the proxy hot path',
        notes  = (
            ('mcp', 'incremental sync only; rebuild is a user action'),
            ('gui', 'Sync on the Assets page; rebuild stays in REST'),
        ),
    ),
    Capability(
        name   = 'Asset import and export (CSV, JSON, OpenAPI)',
        rest   = ('POST /assets/import', 'GET /assets/export'),
        mcp    = ('asset_import_preview',),
        gui    = ('assetsApi.importInventory', 'link:export:/assets/export'),
        tests  = ('test_assets_imports.py', 'test_assets_export.py', 'test_mcp_assets.py', 'assetExport.spec.ts'),
        policy = 'Dry run first; bounded size and rows; YAML aliases refused; export redaction policy',
        notes  = (
            ('mcp', 'dry run only (redacted preview); applying and exports are user actions'),
            ('gui', 'Assets page: Import panel with preview before import; Export of the filtered inventory as JSON or CSV, masked or as recorded when the policy allows'),
        ),
    ),
    Capability(
        name   = 'Asset discovery: DNS, subdomains, ports, GraphQL introspection, scripts, WebSockets',
        rest   = ('POST /assets/resolve', 'POST /assets/graphql-introspection', 'POST /assets/scripts', 'POST /assets/subdomains', 'POST /assets/ports', 'POST /assets/probe', 'POST /assets/certificates', 'POST /assets/websockets'),
        gui    = ('assetsApi.resolve', 'assetsApi.introspect', 'assetsApi.scripts', 'assetsApi.subdomains', 'assetsApi.ports', 'assetsApi.probe', 'assetsApi.certificates', 'assetsApi.websockets'),
        tests  = ('test_assets_resolve.py', 'test_assets_introspect.py', 'test_assets_scripts.py', 'test_assets_ports.py', 'test_assets_probe.py', 'test_assets_certificates.py', 'test_assets_websockets.py'),
        policy = 'User only; resolution asks only the system resolver for in-scope names (200 a run); introspection is one scope-checked, engagement-admitted replay kept in history',
        notes  = (
            ('mcp', 'not exposed: agents read the resulting assets'),
            ('gui', 'Assets page: Resolve names'),
        ),
    ),
    Capability(
        name   = 'Scheduled active re-check of assets',
        rest   = ('GET /assets/recheck', 'PUT /assets/recheck', 'POST /assets/recheck/run'),
        gui    = ('assetsApi.recheck', 'assetsApi.saveRecheck', 'assetsApi.runRecheck'),
        tests  = ('test_assets_recheck.py',),
        policy = 'User only to change or run; off until turned on; every run re-checks scope, excluded networks, engagement rules and the emergency stop host by host through the Discover steps',
        notes  = (
            ('mcp', 'not exposed: agents read the resulting assets'),
            ('gui', 'Assets page: Discover › Re-check on a schedule'),
        ),
    ),
    Capability(
        name   = 'Passive data providers',
        rest   = (
            'GET /asset-providers',
            'PUT /asset-providers/{name}/key',
            'POST /assets/providers/lookup',
        ),
        gui    = ('assetProvidersApi.list', 'assetProvidersApi.setKey', 'assetProvidersApi.lookup'),
        tests  = ('test_asset_providers.py',),
        policy = 'User only; in-scope domains only; daily quota per provider; keys encrypted and never returned; results discovered and attributed to the provider; nothing sent to targets',
        notes  = (('mcp', 'not exposed: third-party lookups are for the user'),),
    ),
    Capability(
        name   = 'Attack surface graph',
        rest   = (
            'GET /assets/graph',
            'GET /assets/graph/views',
            'POST /assets/graph/views',
            'PATCH /assets/graph/views/{view_id}',
            'DELETE /assets/graph/views/{view_id}',
            'GET /assets/graph/snapshot',
        ),
        mcp    = ('asset_graph',),
        gui    = ('assetsApi.graph', 'assetsApi.graphViews', 'assetsApi.saveGraphView', 'assetsApi.updateGraphView', 'assetsApi.deleteGraphView', 'link:PAssetGraph:/assets/graph/snapshot'),
        tests  = ('test_assets_graph.py', 'test_mcp_assets.py', 'assetGraph.spec.ts', 'test_asset_graph_views.py'),
        policy = 'Read-only and bounded (500 nodes, 2,000 edges, depth 3); expanding never sends traffic',
        notes  = (
            ('mcp', 'labels and edge details redacted'),
            ('gui', 'Assets page Graph view: force layout, pan, zoom, highlight, findings and targets toggles, Shift+click focus with depth, saved views and a redacted JSON snapshot'),
        ),
    ),
    Capability(
        name   = 'Bounty program read sync',
        status = 'planned',
    ),
    Capability(
        name   = 'Reports (templates, generation from chosen findings)',
        rest   = (
            'GET /reports',
            'POST /reports',
            'GET /reports/templates',
            'GET /reports/{report_id}',
            'PATCH /reports/{report_id}',
            'DELETE /reports/{report_id}',
        ),
        mcp    = ('report_templates', 'report_list', 'report_get', 'report_create', 'phantom://reports'),
        gui    = ('reportsApi.list', 'reportsApi.create', 'reportsApi.templates', 'reportsApi.get', 'reportsApi.update', 'reportsApi.remove'),
        tests  = ('test_reports_api.py', 'test_mcp_reports.py', 'reports.spec.ts'),
        policy = 'Workspace-isolated; findings, notes and evidence by reference; actor recorded',
        notes  = (
            ('mcp', 'redacted by policy, actor agent; delete is a user action'),
            ('gui', 'Reports: sidebar by status with search, template gallery, two-step new report (template, then chosen findings, details, notes, auto evidence), title, view, details and branding in place, delete confirmed'),
        ),
    ),
    Capability(
        name   = 'Report sections (structured editor)',
        rest   = (
            'POST /reports/{report_id}/sections',
            'PUT /reports/{report_id}/sections/order',
            'PATCH /reports/{report_id}/sections/{section_id}',
            'POST /reports/{report_id}/sections/{section_id}/refresh',
            'DELETE /reports/{report_id}/sections/{section_id}',
            'GET /reports/{report_id}/sections/{section_id}/revisions',
            'POST /reports/{report_id}/sections/{section_id}/revisions/{revision_id}/restore',
        ),
        mcp    = ('report_section_add', 'report_section_update', 'report_section_revisions'),
        gui    = (
            'reportsApi.addSection', 'reportsApi.reorder', 'reportsApi.updateSection', 'reportsApi.refreshSection', 'reportsApi.removeSection',
            'reportsApi.revisions', 'reportsApi.restoreRevision',
        ),
        tests  = ('test_reports_sections.py', 'test_mcp_reports.py', 'test_report_revisions.py', 'reports.spec.ts'),
        policy = 'Finding data read live; locked while final',
        notes  = (
            ('mcp', 'placeholders refused, append for drafts, earlier versions readable; reorder, refresh, restore and delete are user actions'),
            ('gui', 'outline (drag or Alt+arrows to reorder, include toggle, add by kind or finding, delete in place), live Markdown section editor with autosave, live finding card with evidence and Refresh'),
        ),
    ),
    Capability(
        name   = 'Report review (comments, status, snapshots)',
        rest   = (
            'GET /reports/{report_id}/comments',
            'POST /reports/{report_id}/comments',
            'PATCH /reports/{report_id}/comments/{comment_id}',
            'DELETE /reports/{report_id}/comments/{comment_id}',
            'POST /reports/{report_id}/status',
            'GET /reports/{report_id}/snapshots',
            'POST /reports/{report_id}/snapshots',
            'GET /reports/{report_id}/snapshots/{snapshot_id}',
            'GET /reports/{report_id}/history',
        ),
        mcp    = ('report_comment_add', 'report_status'),
        gui    = (
            'reportsApi.comments', 'reportsApi.addComment', 'reportsApi.updateComment', 'reportsApi.removeComment',
            'reportsApi.status', 'reportsApi.snapshots', 'reportsApi.createSnapshot', 'reportsApi.history',
        ),
        tests  = ('test_reports_review.py', 'test_mcp_reports.py', 'test_report_approvals.py'),
        policy = 'Final only from review, validated, snapshotted and locked; agents move the status with reports.update',
        notes  = (
            ('mcp', 'agents comment and move the status (report_status); snapshots and resolving are user actions'),
            ('gui', 'status with Submit / Finalize (confirmed, errors listed, forcing needs a second click) / Reopen, lock banner, comments per section or report with resolve, snapshots drawer (snapshot content is read through its HTML export)'),
        ),
    ),
    Capability(
        name   = 'Report validation, preview and export (Markdown, HTML, PDF via print)',
        rest   = (
            'GET /reports/{report_id}/validate',
            'GET /reports/{report_id}/render',
            'GET /reports/{report_id}/export',
            'GET /reports/{report_id}/snapshots/{snapshot_id}/export',
        ),
        mcp    = ('report_validate', 'report_render', 'report_export'),
        gui    = (
            'reportsApi.validate', 'reportsApi.render',
            'link:exportUrl:/reports/{}/export', 'link:exportUrl:/reports/{}/snapshots/{}/export',
        ),
        tests  = ('test_reports_export.py', 'test_reports_render.py', 'test_mcp_reports.py', 'reports.spec.ts'),
        policy = 'Export redaction policy; blocking errors refuse export unless forced; safe HTML with no-script CSP',
        notes  = (
            ('mcp', 'preview and validation redacted; report_export needs reports.export (and sensitive.read to keep secrets in the file)'),
            ('gui', 'validation panel and outline dots (click leads to the fix), preview in a frame with sandbox="", export Markdown / HTML / PDF (print dialog), 409 errors listed with Export anyway'),
        ),
    ),
    Capability(
        name   = 'External report submission',
        policy = 'Never by an agent; the user hands a checked draft off on the platform (report drafts, user-only hand-off with confirmation)',
        status = 'planned',
        notes  = (('mcp', 'human handoff; agents may prepare drafts but the hand-off is user only'),),
    ),
)


EXEMPT_REST: Dict[str, str] = {
    'GET /oob/{token}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'GET /oob/{token}/{rest:path}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'POST /oob/{token}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'POST /oob/{token}/{rest:path}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'PUT /oob/{token}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'PUT /oob/{token}/{rest:path}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'PATCH /oob/{token}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'PATCH /oob/{token}/{rest:path}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'DELETE /oob/{token}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'DELETE /oob/{token}/{rest:path}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'OPTIONS /oob/{token}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'OPTIONS /oob/{token}/{rest:path}': 'The public out-of-band callback endpoint targets call; it records requests to minted tokens and is not a user capability.',
    'GET /system/health': 'Liveness probe for the launcher and Docker health checks; not a user capability.',
    'GET /system/metrics': 'Prometheus metrics for monitoring by the operator (totals only, behind the access token when one is set); not a user capability.',
    'POST /workers/claim': 'The scan worker protocol of a private execution environment, authenticated with the token of that environment (scripts/scan_worker.py); not a user capability.',
    'POST /workers/scans/{scan_id}/log': 'The scan worker protocol of a private execution environment, authenticated with the token of that environment (scripts/scan_worker.py); not a user capability.',
    'POST /workers/scans/{scan_id}/progress': 'The scan worker protocol of a private execution environment, authenticated with the token of that environment (scripts/scan_worker.py); not a user capability.',
    'POST /workers/scans/{scan_id}/findings': 'The scan worker protocol of a private execution environment, authenticated with the token of that environment (scripts/scan_worker.py); not a user capability.',
    'POST /workers/scans/{scan_id}/lease': 'The scan worker protocol of a private execution environment, authenticated with the token of that environment (scripts/scan_worker.py); not a user capability.',
    'POST /workers/scans/{scan_id}/complete': 'The scan worker protocol of a private execution environment, authenticated with the token of that environment (scripts/scan_worker.py); not a user capability.',
}

EXEMPT_MCP: Dict[str, str] = {}

EXEMPT_GUI: Dict[str, str] = {}
