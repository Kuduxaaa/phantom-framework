"""
Recorded shapes of HackerOne Hacker API answers, and a mock transport
that serves them, so adapter tests never reach the network.
"""

import json

from typing import Any, Dict, List, Optional

import httpx


def program(handle: str, name: str, state: str = 'public_mode', submission: str = 'open', bounties: bool = True, identifier: str = '1', **extra: Any) -> Dict[str, Any]:
    return {
        'id':   identifier,
        'type': 'program',
        'attributes': {
            'handle': handle, 'name': name, 'currency': 'usd', 'state': state, 'submission_state': submission,
            'offers_bounties': bounties, 'started_accepting_at': '2024-01-01T00:00:00.000Z',
            'policy': f'# {name} policy\n\nNo denial of service.',
            **extra,
        },
    }


def scope(identifier: str, asset_type: str, asset: str, submission: bool = True, bounty: Optional[bool] = True, instruction: str = '', severity: str = 'critical') -> Dict[str, Any]:
    attributes: Dict[str, Any] = {
        'asset_type': asset_type, 'asset_identifier': asset, 'eligible_for_submission': submission,
        'instruction': instruction, 'max_severity': severity, 'updated_at': '2024-06-01T00:00:00.000Z',
    }

    if bounty is not None:
        attributes['eligible_for_bounty'] = bounty

    return {'id': identifier, 'type': 'structured-scope', 'attributes': attributes}


def report(identifier: str, title: str, state: str, handle: str = 'acme', rating: Optional[str] = 'high') -> Dict[str, Any]:
    relationships: Dict[str, Any] = {'program': {'data': {'id': '1', 'type': 'program', 'attributes': {'handle': handle}}}}

    if rating:
        relationships['severity'] = {'data': {'id': '9', 'type': 'severity', 'attributes': {'rating': rating}}}

    return {
        'id': identifier, 'type': 'report',
        'attributes': {'title': title, 'state': state, 'created_at': '2024-05-01T10:00:00.000Z', 'closed_at': None, 'vulnerability_information': 'secret details'},
        'relationships': relationships,
    }


class HackerOneFixture:
    """
    Serves programs and scopes; counts calls; can refuse, rate limit or
    fail on demand.
    """

    def __init__(self, programs: List[Dict[str, Any]], scopes: Dict[str, List[Dict[str, Any]]], page_size: int = 100, reports: Optional[List[Dict[str, Any]]] = None):
        self.programs = programs
        self.reports = reports or []
        self.scopes = scopes
        self.page_size = page_size
        self.calls: List[str] = []
        self.auth: Optional[str] = None
        self.refuse: Optional[int] = None
        self.limited = 0
        self.weaknesses: Dict[str, List[Dict[str, Any]]] = {}
        self.exclusions: Dict[str, List[Dict[str, Any]]] = {}
        self.hacktivity: List[Dict[str, Any]] = []
        self.balance = 0
        self.earned: List[Dict[str, Any]] = []
        self.payouts: List[Dict[str, Any]] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(f'{request.url.path}?{request.url.query.decode()}')
        self.auth = request.headers.get('authorization')

        if self.refuse:
            return httpx.Response(self.refuse, json={'errors': [{'title': 'refused'}]})

        if self.limited:
            self.limited -= 1

            return httpx.Response(429, headers={'Retry-After': '1'})

        path = request.url.path.removeprefix('/v1/hackers')
        number = int(request.url.params.get('page[number]', '1'))

        if path == '/me/reports':
            return self.page(self.reports, number, '/me/reports')

        if path == '/programs':
            return self.page(self.programs, number, '/programs')

        parts = path.strip('/').split('/')

        if len(parts) == 2 and parts[0] == 'programs':
            found = next((item for item in self.programs if item['attributes']['handle'] == parts[1]), None)

            return httpx.Response(200, json=found) if found else httpx.Response(404, json={})

        if len(parts) == 3 and parts[2] == 'weaknesses' and parts[1] in self.weaknesses:
            return self.page(self.weaknesses[parts[1]], number, path)

        if len(parts) == 3 and parts[2] == 'scope_exclusions' and parts[1] in self.exclusions:
            return httpx.Response(200, json={'data': self.exclusions[parts[1]]})

        if path == '/hacktivity':
            return self.page(self.hacktivity, number, path)

        if path == '/payments/balance':
            return httpx.Response(200, json={'data': {'balance': self.balance}})

        if path == '/payments/earnings':
            return self.page(self.earned, number, path)

        if path == '/payments/payouts':
            return self.page(self.payouts, number, path)

        if len(parts) == 3 and parts[2] == 'structured_scopes':
            if parts[1] not in self.scopes:
                return httpx.Response(404, json={})

            return self.page(self.scopes[parts[1]], number, path)

        return httpx.Response(404, json={})

    def page(self, items: List[Dict[str, Any]], number: int, path: str) -> httpx.Response:
        start = (number - 1) * self.page_size
        chunk = items[start:start + self.page_size]
        links: Dict[str, Any] = {'self': f'https://api.hackerone.com/v1/hackers{path}?page%5Bnumber%5D={number}'}

        if start + self.page_size < len(items):
            links['next'] = f'https://api.hackerone.com/v1/hackers{path}?page%5Bnumber%5D={number + 1}&page%5Bsize%5D={self.page_size}'

        return httpx.Response(200, content=json.dumps({'data': chunk, 'links': links}), headers={'Content-Type': 'application/json'})


async def no_wait(seconds: float) -> None:
    return None
