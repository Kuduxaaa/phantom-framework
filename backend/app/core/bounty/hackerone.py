"""
HackerOne through its Hacker API (`https://api.hackerone.com/v1/hackers`),
with the researcher's API username and token (HTTP basic auth). Read
only: the account, the programs it can see, a program's details, its
structured scopes, and the researcher's own reports.

Pages follow `links.next`; a `429` waits for `Retry-After` (at most 30
seconds) and retries up to three times; `401` is `auth_failed`, `403`
`forbidden`, `404` `not_found`, anything else that fails `unavailable`.
"""

import asyncio

from typing import Any, Dict, List, Optional, Set

import httpx

from app.core.bounty.activity import activities
from app.core.bounty.types import REFUSALS, ProgramPage, ProviderError, ProviderIdentity, ProviderProgram, ProviderReport, ProviderScope


BASE = 'https://api.hackerone.com/v1/hackers'

RETRIES = 3

MAX_WAIT = 30.0

MAX_PAGES = 50

STATE = {'public_mode': 'public', 'soft_launched': 'private'}

SUBMISSION = {'open': 'open', 'paused': 'paused', 'disabled': 'closed'}


class HackerOneProvider:
    """
    The HackerOne adapter.

    Args:
        username: API identifier of the researcher.
        token: API token.
        transport: Replaces the network, for fixture tests.
    """

    name = 'hackerone'

    capabilities = ('account', 'programs', 'program_details', 'scopes', 'reports', 'weaknesses', 'hacktivity', 'earnings', 'report_activity')

    def __init__(self, username: str, token: str, transport: Optional[httpx.AsyncBaseTransport] = None, sleep=asyncio.sleep):
        self._client = httpx.AsyncClient(
            base_url  = BASE,
            auth      = (username, token),
            headers   = {'Accept': 'application/json', 'User-Agent': 'Phantom research workstation'},
            timeout   = 20.0,
            transport = transport,
            trust_env = False,
        )
        self._username = username
        self._sleep = sleep
        self.drift: Set[str] = set()
        self.partial: Optional[ProviderError] = None

    async def close(self) -> None:
        await self._client.aclose()

    def listed(self, data: Any) -> List[Dict[str, Any]]:
        """
        The `data` list of a JSON:API answer.

        Raises:
            ProviderError: `api_changed` when the answer has no such list.
        """

        if not isinstance(data, dict) or not isinstance(data.get('data'), list):
            raise ProviderError('api_changed', 'HackerOne answered without the list of items Phantom reads; its API may have changed')

        return [item for item in data['data'] if isinstance(item, dict)]

    async def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        One GET with retries on rate limits, as JSON.

        Raises:
            ProviderError: The call failed.
        """

        for attempt in range(RETRIES + 1):
            try:
                response = await self._client.get(path, params=params)
            except httpx.HTTPError as error:
                raise ProviderError('unavailable', f'HackerOne could not be reached: {error.__class__.__name__}') from error

            if response.status_code == 429 and attempt < RETRIES:
                try:
                    wait = min(float(response.headers.get('Retry-After', '2')), MAX_WAIT)
                except ValueError:
                    wait = 2.0

                await self._sleep(wait)
                continue

            if response.status_code == 401:
                raise ProviderError('auth_failed', 'HackerOne refused the API username or token', 401)

            if response.status_code == 403:
                raise ProviderError('forbidden', 'This HackerOne account may not read that', 403)

            if response.status_code == 404:
                raise ProviderError('not_found', 'HackerOne has no such program for this account', 404)

            if response.status_code == 429:
                raise ProviderError('rate_limited', 'HackerOne is rate limiting this account; try again later', 429)

            if response.status_code >= 400:
                raise ProviderError('unavailable', f'HackerOne answered {response.status_code}', response.status_code)

            try:
                data = response.json()
            except ValueError as error:
                raise ProviderError('bad_response', 'HackerOne answered with something that is not JSON') from error

            if not isinstance(data, dict):
                raise ProviderError('api_changed', 'HackerOne answered with something Phantom does not read; its API may have changed')

            return data

        raise ProviderError('rate_limited', 'HackerOne is rate limiting this account; try again later', 429)

    async def identity(self) -> ProviderIdentity:
        """
        Check the credentials by listing one program (the Hacker API has
        no profile call for every account) and return the username.
        """

        await self.get('/programs', {'page[size]': 1})

        return ProviderIdentity(username=self._username)

    async def programs(self, page: Optional[str] = None) -> ProgramPage:
        """
        One page of the programs the account can see; `page` is the
        `links.next` of the previous one.
        """

        data = await self.get(page or '/programs', None if page else {'page[size]': 100})
        programs = tuple(program_of(item, self.drift) for item in self.listed(data))
        following = (data.get('links') or {}).get('next')

        return ProgramPage(programs=programs, next_page=relative(following))

    async def all_programs(self) -> List[ProviderProgram]:
        """
        Every program, following pages (at most 50). When a later page
        fails, the programs read so far are returned and the failure is
        kept in `partial`, so the caller knows the list is incomplete.

        Raises:
            ProviderError: The first page failed, or the credentials were
                refused on any page.
        """

        found: List[ProviderProgram] = []
        page: Optional[str] = None
        self.partial = None

        for _ in range(MAX_PAGES):
            try:
                result = await self.programs(page)

            except ProviderError as error:
                if not found or error.code in REFUSALS:
                    raise

                self.partial = error

                break

            found.extend(result.programs)
            page = result.next_page

            if not page:
                break

        return found

    async def program(self, handle: str) -> ProviderProgram:
        data = await self.get(f'/programs/{handle}')

        return program_of(data, self.drift)

    async def scopes(self, handle: str) -> List[ProviderScope]:
        """
        Every structured scope item of a program, following pages.
        """

        found: List[ProviderScope] = []
        page: Optional[str] = f'/programs/{handle}/structured_scopes'
        params: Optional[Dict[str, Any]] = {'page[size]': 100}

        for _ in range(MAX_PAGES):
            data = await self.get(page, params)
            found.extend(scope_of(item) for item in self.listed(data))
            page, params = relative((data.get('links') or {}).get('next')), None

            if not page:
                break

        return found

    async def paged(self, path: str, params: Optional[Dict[str, Any]] = None, limit: int = MAX_PAGES) -> List[Dict[str, Any]]:
        """
        Every item of a paged list, following `links.next` on the API.
        """

        found: List[Dict[str, Any]] = []
        page: Optional[str] = path
        query: Optional[Dict[str, Any]] = {'page[size]': 100, **(params or {})}

        for _ in range(limit):
            data = await self.get(page, query)
            found.extend(self.listed(data))
            page, query = relative((data.get('links') or {}).get('next')), None

            if not page:
                break

        return found

    async def weaknesses(self, handle: str) -> List[Dict[str, Any]]:
        """
        The weakness types the program lists, with their CWE.
        """

        return [
            {'name': str(attributes.get('name') or ''), 'cwe': (str(attributes.get('external_id')).upper() if attributes.get('external_id') else None)}
            for attributes in (item.get('attributes') or {} for item in await self.paged(f'/programs/{handle}/weaknesses'))
            if attributes.get('name')
        ]

    async def exclusions(self, handle: str) -> List[Dict[str, Any]]:
        """
        The report categories the program excludes from rewards.
        """

        data = await self.get(f'/programs/{handle}/scope_exclusions')

        return [
            {'category': str(attributes.get('category') or ''), 'details': attributes.get('details')}
            for attributes in (item.get('attributes') or {} for item in self.listed(data))
            if attributes.get('category')
        ]

    async def hacktivity(self, handle: str, limit: int = 25) -> List[Dict[str, Any]]:
        """
        The program's disclosed reports on Hacktivity, newest first; only
        items marked disclosed are kept.
        """

        data = await self.get('/hacktivity', {'queryString': f'team:{handle} AND disclosed:true', 'page[size]': min(limit, 100)})
        found = []

        for item in self.listed(data):
            attributes = item.get('attributes') or {}

            if attributes.get('disclosed') is not True:
                continue

            found.append({
                'title': attributes.get('title'), 'url': attributes.get('url'), 'severity': attributes.get('severity_rating'), 'cwe': attributes.get('cwe'),
                'awarded': attributes.get('total_awarded_amount'), 'disclosed_at': attributes.get('disclosed_at'), 'substate': attributes.get('substate'),
            })

        return found

    async def earnings(self) -> Dict[str, Any]:
        """
        The researcher's balance, earnings and payouts as HackerOne
        recorded them (amounts in USD).
        """

        balance = await self.get('/payments/balance')
        earned = await self.paged('/payments/earnings', limit=10)
        paid = await self.paged('/payments/payouts', limit=10)
        items = []

        for item in earned:
            attributes = item.get('attributes') or {}
            team = ((item.get('relationships') or {}).get('team') or {}).get('data') or {}
            items.append({'kind': str(item.get('type') or 'earning'), 'amount': attributes.get('amount'), 'at': attributes.get('created_at'), 'program': (team.get('attributes') or {}).get('handle')})

        return {
            'balance':  (balance.get('data') or {}).get('balance') if isinstance(balance.get('data'), dict) else None,
            'earnings': items,
            'payouts':  [{'amount': (row.get('attributes') or row).get('amount'), 'at': (row.get('attributes') or row).get('paid_out_at'), 'status': (row.get('attributes') or row).get('status')} for row in paid],
            'currency': 'usd',
        }

    async def report_activity(self, ident: str) -> Dict[str, Any]:
        """
        A report's details and the activities HackerOne lists on it.
        """

        data = await self.get(f'/reports/{ident}')
        item = data.get('data') if isinstance(data.get('data'), dict) else {}
        attributes = item.get('attributes') if isinstance(item.get('attributes'), dict) else {}
        listed = ((item.get('relationships') or {}).get('activities') or {}).get('data') or []

        return {'state': attributes.get('state') or attributes.get('substate'), 'severity': None, 'activities': activities(listed if isinstance(listed, list) else [])}

    async def reports(self) -> List[ProviderReport]:
        """
        The researcher's own reports, following pages.
        """

        found: List[ProviderReport] = []
        page: Optional[str] = '/me/reports'
        params: Optional[Dict[str, Any]] = {'page[size]': 100}

        for _ in range(MAX_PAGES):
            data = await self.get(page, params)
            found.extend(report_of(item) for item in data.get('data') or [] if isinstance(item, dict))
            page, params = relative((data.get('links') or {}).get('next')), None

            if not page:
                break

        return found


def relative(link: Optional[str]) -> Optional[str]:
    """
    A `links.next` URL relative to the API base, or None when it points
    elsewhere (never follow a link off the API).
    """

    if not link:
        return None

    if link.startswith(BASE):
        return link[len(BASE):] or '/'

    return link if link.startswith('/') and not link.startswith('//') else None


FACT_FIELDS = {
    'triage_active':    ('triage_active', bool),
    'fast_payments':    ('fast_payments', bool),
    'safe_harbor':      ('gold_standard_safe_harbor', bool),
    'open_scope':       ('open_scope', bool),
    'bounty_splitting': ('allows_bounty_splitting', bool),
    'my_reports':       ('number_of_reports_for_user', int),
    'my_valid_reports': ('number_of_valid_reports_for_user', int),
    'my_earned':        ('bounty_earned_for_user', float),
}


def facts_of(attributes: Dict[str, Any]) -> Dict[str, Any]:
    """
    The directory facts HackerOne states for a program; a missing or
    mistyped field is left out rather than guessed.
    """

    found: Dict[str, Any] = {}

    for name, (field, kind) in FACT_FIELDS.items():
        value = attributes.get(field)

        if kind is bool and isinstance(value, bool):
            found[name] = value
        elif kind is not bool and isinstance(value, (int, float)) and not isinstance(value, bool):
            found[name] = kind(value)

    return found


def program_of(item: Dict[str, Any], drift: Optional[Set[str]] = None) -> ProviderProgram:
    """
    A program from its JSON:API item; values of `state` and
    `submission_state` Phantom does not know are added to `drift`.
    """

    attributes = item.get('attributes')

    if not isinstance(attributes, dict):
        raise ProviderError('api_changed', 'A HackerOne program came without attributes; its API may have changed')

    handle = str(attributes.get('handle') or '')

    if not handle:
        raise ProviderError('bad_response', 'A HackerOne program came without a handle')

    if drift is not None:
        for field, known in (('state', STATE), ('submission_state', SUBMISSION)):
            value = attributes.get(field)

            if value is not None and str(value) not in known:
                drift.add(f'{field}={value}')

    return ProviderProgram(
        provider_id     = str(item.get('id') or handle),
        handle          = handle,
        name            = ' '.join(str(attributes.get('name') or handle).split()),
        url             = f'https://hackerone.com/{handle}',
        visibility      = STATE.get(str(attributes.get('state')), 'unknown'),
        submissions     = SUBMISSION.get(str(attributes.get('submission_state')), 'unknown'),
        offers_bounties = attributes.get('offers_bounties') if isinstance(attributes.get('offers_bounties'), bool) else None,
        currency        = attributes.get('currency'),
        policy          = attributes.get('policy'),
        started_at      = attributes.get('started_accepting_at'),
        facts           = facts_of(attributes),
        raw             = {key: value for key, value in attributes.items() if key != 'policy'},
    )


def scope_of(item: Dict[str, Any]) -> ProviderScope:
    attributes = item.get('attributes') or {}
    bounty = attributes.get('eligible_for_bounty')

    return ProviderScope(
        provider_id  = str(item.get('id') or attributes.get('asset_identifier')),
        asset_type   = str(attributes.get('asset_type') or 'OTHER'),
        identifier   = str(attributes.get('asset_identifier') or '').strip(),
        in_scope     = bool(attributes.get('eligible_for_submission', True)),
        bounty       = bounty if isinstance(bounty, bool) else None,
        instruction  = attributes.get('instruction'),
        max_severity = attributes.get('max_severity'),
        updated_at   = attributes.get('updated_at'),
    )


def report_of(item: Dict[str, Any]) -> ProviderReport:
    attributes = item.get('attributes') or {}
    relationships = item.get('relationships') or {}
    program = (((relationships.get('program') or {}).get('data') or {}).get('attributes') or {}).get('handle')
    severity = (((relationships.get('severity') or {}).get('data') or {}).get('attributes') or {}).get('rating')
    identifier = str(item.get('id') or '')

    if not identifier:
        raise ProviderError('bad_response', 'A HackerOne report came without an id')

    return ProviderReport(
        provider_id    = identifier,
        title          = str(attributes.get('title') or f'Report {identifier}'),
        state          = str(attributes.get('state') or 'unknown'),
        url            = f'https://hackerone.com/reports/{identifier}',
        program_handle = program,
        severity       = severity,
        created_at     = attributes.get('created_at'),
        closed_at      = attributes.get('closed_at'),
        raw            = {key: value for key, value in attributes.items() if key not in ('vulnerability_information',)},
    )
