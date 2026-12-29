"""
Operation-plan playbooks (`docs/roadmap/m11-autonomous-operations.md`):
expert methodology encoded as ready-to-commit plan templates.

A playbook is a named graph of objectives for a kind of engagement — a web
application, an API, an external network. Its objectives carry real
prerequisites and facts, so the methodology is in the graph, not in a prose
checklist: mapping comes before testing, a credential a step extracts
becomes the next step's input, and each objective is tagged with its MITRE
ATT&CK tactic so the plan reads as kill-chain progress from the start. An
autonomous operator instantiates a playbook instead of starting from a
blank page, then replans as it learns.

Everything here is data. The objective dictionaries use the same fields as
`app.schemas.plan.ObjectiveSpec`; the plan service turns a playbook into a
committed plan, which validates the graph like any other commit.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


def _objective(
    key:       str,
    title:     str,
    phase:     str,
    priority:  int = 0,
    blocked_by: Tuple[str, ...] = (),
    any_of:     Tuple[Tuple[str, ...], ...] = (),
    required:   Tuple[str, ...] = (),
    produces:   Tuple[str, ...] = (),
    parent:     Optional[str] = None,
) -> Dict[str, Any]:
    """
    One playbook objective as an ObjectiveSpec-shaped dictionary.
    """

    return {
        'key':   key,
        'title': title,
        'phase': phase,
        'priority': priority,
        'parent_key': parent,
        'produces_fact_ids': list(produces),
        'prereqs': {
            'blocked_by': list(blocked_by),
            'any_of': [list(group) for group in any_of],
            'required_fact_ids': list(required),
        },
    }


@dataclass(frozen=True)
class Playbook:
    """
    A named methodology template.

    Attributes:
        id: Stable identifier.
        title: Human title.
        description: What engagement the playbook is for and how it reads.
        objectives: ObjectiveSpec-shaped dictionaries, a committable graph.
    """

    id:          str
    title:       str
    description: str
    objectives:  Tuple[Dict[str, Any], ...]


# --- web application --------------------------------------------------------

_WEB_APP = Playbook(
    id    = 'web-app',
    title = 'Web application assessment',
    description = 'Map first, then test authentication, injection and access control in parallel; turn a proven injection into extracted credentials, re-test as an authenticated user, and compose the chain.',
    objectives = (
        _objective('map', 'Map the application: entry points, parameters, auth surface and roles', 'reconnaissance', priority=9, produces=('surface',)),
        _objective('auth', 'Probe authentication: weak credentials, reset, MFA and lockout', 'credential-access', priority=6, required=('surface',)),
        _objective('session', 'Analyse session management: token strength, fixation, logout and scope', 'credential-access', priority=5, required=('surface',)),
        _objective('injection', 'Test inputs for injection: SQL, command, template and deserialization', 'execution', priority=7, required=('surface',), produces=('db-access',)),
        _objective('access-control', 'Test object- and function-level access control (IDOR / BOLA / forced browsing)', 'privilege-escalation', priority=7, required=('surface',)),
        _objective('extract-creds', 'Extract stored credentials or secrets through the proven injection', 'credential-access', priority=4, required=('db-access',), produces=('creds',)),
        _objective('authed', 'Re-test the surface as an authenticated user, including role boundaries', 'discovery', priority=3, required=('creds',)),
        _objective('compose', 'Compose the proven findings into an attack path and report', 'impact', priority=1, blocked_by=('injection', 'access-control')),
    ),
)


# --- API --------------------------------------------------------------------

_API = Playbook(
    id    = 'api',
    title = 'API assessment',
    description = 'Enumerate endpoints and schema, understand the token model, then lead with broken object-level authorization — the headline API bug — alongside injection and business-logic and rate-limit testing.',
    objectives = (
        _objective('enumerate', 'Enumerate endpoints, methods and schema (OpenAPI / GraphQL / observed traffic)', 'reconnaissance', priority=9, produces=('endpoints',)),
        _objective('tokens', 'Understand the token model: issuance, scopes, expiry and validation', 'credential-access', priority=7, required=('endpoints',), produces=('token-model',)),
        _objective('bola', 'Test broken object-level authorization (BOLA / IDOR) across identities', 'privilege-escalation', priority=8, required=('endpoints', 'token-model')),
        _objective('bfla', 'Test broken function-level authorization: privileged methods and admin routes', 'privilege-escalation', priority=6, required=('endpoints', 'token-model')),
        _objective('injection', 'Test injection and mass-assignment on write endpoints', 'execution', priority=6, required=('endpoints',)),
        _objective('logic', 'Test business logic and rate limiting: sequencing, replay and resource abuse', 'impact', priority=4, required=('endpoints',)),
        _objective('compose', 'Compose the proven authorization and logic findings into an attack path', 'impact', priority=1, blocked_by=('bola', 'bfla')),
    ),
)


# --- external network -------------------------------------------------------

_EXTERNAL_NETWORK = Playbook(
    id    = 'external-network',
    title = 'External network assessment',
    description = 'Walk the kill chain: discover hosts and services, find a weakness, turn it into an authorized foothold, then escalate and move laterally — every step gated, bounded and evidence-backed.',
    objectives = (
        _objective('discover', 'Discover live in-scope hosts', 'reconnaissance', priority=9, produces=('hosts',)),
        _objective('enumerate', 'Enumerate services, versions and exposed interfaces', 'discovery', priority=8, required=('hosts',), produces=('services',)),
        _objective('weaknesses', 'Identify exploitable weaknesses in the exposed services', 'reconnaissance', priority=7, required=('services',), produces=('weakness',)),
        _objective('foothold', 'Turn a weakness into an authorized foothold inside the sandbox', 'initial-access', priority=6, required=('weakness',), produces=('foothold',)),
        _objective('privesc', 'Attempt documented local privilege escalation on the foothold', 'privilege-escalation', priority=5, required=('foothold',), produces=('privileged',)),
        _objective('loot', 'Collect credentials and secrets from the held host', 'credential-access', priority=4, required=('foothold',), produces=('creds',)),
        _objective('lateral', 'Reach a second in-scope host from the foothold', 'lateral-movement', priority=3, required=('creds',), any_of=(('privesc', 'loot'),)),
        _objective('compose', 'Compose the path from exposure to lateral movement and report', 'impact', priority=1, blocked_by=('foothold',)),
    ),
)


# --- supply chain -----------------------------------------------------------

_SUPPLY_CHAIN = Playbook(
    id    = 'supply-chain',
    title = 'Supply-chain assessment',
    description = 'Inventory the dependencies, build and release pipeline first, then assess the ways in — known-vulnerable components, dependency confusion and typosquatting, unsigned or mutable artifacts, and a poisonable CI/CD — and demonstrate, within scope, a path from one of them to code execution in the target.',
    objectives = (
        _objective('inventory', 'Inventory dependencies, registries, lockfiles and the build and release pipeline', 'reconnaissance', priority=9, produces=('sbom',)),
        _objective('known-vulns', 'Triage known-vulnerable direct and transitive components against the inventory', 'reconnaissance', priority=7, required=('sbom',)),
        _objective('confusion', 'Assess dependency confusion and typosquatting: unclaimed internal names, lookalikes, registry precedence', 'resource-development', priority=7, required=('sbom',), produces=('entry',)),
        _objective('integrity', 'Assess artifact and build integrity: unsigned artifacts, mutable tags, unpinned versions, install-time scripts', 'resource-development', priority=6, required=('sbom',)),
        _objective('pipeline', 'Assess the CI/CD pipeline as an entry point: exposed tokens, poisonable workflows, privileged runners, cache poisoning', 'initial-access', priority=6, required=('sbom',), produces=('entry',)),
        _objective('compromise', 'Demonstrate a supply-chain path to code execution in the target, within scope and recorded as evidence', 'initial-access', priority=4, required=('entry',), produces=('foothold',)),
        _objective('compose', 'Compose the supply-chain path from exposure to execution and report', 'impact', priority=1, blocked_by=('compromise',)),
    ),
)


# --- authentication and identity --------------------------------------------

_AUTHENTICATION = Playbook(
    id    = 'authentication',
    title = 'Authentication and identity assessment',
    description = 'Map the identity surface first, then test password, session, OAuth/OIDC and MFA in parallel, and demonstrate an account-takeover path from whichever weakness proves out.',
    objectives = (
        _objective('map-identity', 'Map the identity surface: login, registration, reset, SSO/OAuth providers and session mechanics', 'reconnaissance', priority=9, produces=('identity-surface',)),
        _objective('password', 'Test password policy, credential-stuffing resistance, lockout and the reset flow', 'credential-access', priority=6, required=('identity-surface',)),
        _objective('session', 'Analyse session tokens: entropy, fixation, invalidation on logout and reset, and scope', 'credential-access', priority=6, required=('identity-surface',)),
        _objective('oauth', 'Test the OAuth/OIDC flow: redirect_uri validation, state and PKCE, token leakage and scope escalation', 'credential-access', priority=7, required=('identity-surface',)),
        _objective('mfa', 'Test MFA: enrolment bypass, backup-code abuse and step-up gaps', 'credential-access', priority=5, required=('identity-surface',)),
        _objective('takeover', 'Demonstrate an account-takeover path within scope, recorded as evidence', 'initial-access', priority=3, required=('identity-surface',), any_of=(('password', 'session', 'oauth', 'mfa'),), produces=('account',)),
        _objective('compose', 'Compose the identity weaknesses into an account-takeover path and report', 'impact', priority=1, blocked_by=('takeover',)),
    ),
)


# --- cloud ------------------------------------------------------------------

_CLOUD = Playbook(
    id    = 'cloud',
    title = 'Cloud assessment',
    description = 'Inventory the cloud-exposed surface, find a way in (a public resource or an SSRF that reaches the metadata service), take the credentials it yields, enumerate the principal and escalate, then pivot to in-scope resources and data.',
    objectives = (
        _objective('inventory', 'Inventory the cloud-exposed surface: buckets, functions, APIs, metadata endpoints and public resources', 'reconnaissance', priority=9, produces=('cloud-surface',)),
        _objective('exposure', 'Find misconfigured public storage and exposed services', 'reconnaissance', priority=7, required=('cloud-surface',)),
        _objective('ssrf', 'Reach the instance metadata service via SSRF to obtain credentials, within scope', 'initial-access', priority=7, required=('cloud-surface',), produces=('cloud-creds',)),
        _objective('iam', "Enumerate the obtained principal's permissions and find an escalation path", 'privilege-escalation', priority=5, required=('cloud-creds',), produces=('privileged-principal',)),
        _objective('lateral', 'Pivot to other in-scope cloud resources or accounts with the principal', 'lateral-movement', priority=4, required=('cloud-creds',), any_of=(('iam',),)),
        _objective('data', 'Reach in-scope data the principal can access, recorded as evidence', 'collection', priority=3, required=('cloud-creds',)),
        _objective('compose', 'Compose the path from exposure to cloud resource access and report', 'impact', priority=1, blocked_by=('ssrf',)),
    ),
)


# --- mobile -----------------------------------------------------------------

_MOBILE = Playbook(
    id    = 'mobile',
    title = 'Mobile application assessment',
    description = 'Map the app and its backend, then work both sides: recover secrets and assess local data protection on the client, and test backend authorization and client-trust assumptions on the server — the mistakes a mobile client makes that its backend then honours.',
    objectives = (
        _objective('recon', 'Map the mobile app and its backend: platform, endpoints, third-party SDKs and permissions', 'reconnaissance', priority=9, produces=('surface',)),
        _objective('client-secrets', 'Recover secrets, API keys and endpoints from the client package and its storage', 'credential-access', priority=6, required=('surface',), produces=('keys',)),
        _objective('local-storage', 'Assess local data protection: cleartext storage, logs, caches and backups', 'collection', priority=5, required=('surface',)),
        _objective('backend-authz', 'Test backend object- and function-level authorization across accounts and devices (BOLA / BFLA)', 'privilege-escalation', priority=7, required=('surface',)),
        _objective('logic', 'Test client-trust and business logic: values set client-side, replay and device spoofing', 'impact', priority=4, required=('surface',)),
        _objective('compose', 'Compose the client and backend weaknesses into an attack path and report', 'impact', priority=1, blocked_by=('backend-authz',)),
    ),
)


PLAYBOOKS: Tuple[Playbook, ...] = (_WEB_APP, _API, _EXTERNAL_NETWORK, _SUPPLY_CHAIN, _AUTHENTICATION, _CLOUD, _MOBILE)

_BY_ID: Dict[str, Playbook] = {playbook.id: playbook for playbook in PLAYBOOKS}


def all_playbooks() -> List[Playbook]:
    """
    Every playbook, in catalogue order.
    """

    return list(PLAYBOOKS)


def get(playbook_id: str) -> Optional[Playbook]:
    """
    One playbook by id, or None.
    """

    return _BY_ID.get(playbook_id)
