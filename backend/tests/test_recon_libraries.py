"""
Common client-side libraries matched against OSV.dev's own npm
advisories, by the exact version the page shows (`m3-scanner-assets.md`,
"Known-vulnerable versions of common web libraries").
"""

import asyncio
import json

import httpx
import pytest

from aiohttp import web
from fastapi.testclient import TestClient

from app.core.assets.fingerprints import Technology
from app.core.recon.libraries import library_checks, packages_of
from app.services import dependency_check
from tests.annotations_support import workspace_url
from tests.scan_lab import Lab, serving
from tests.test_recon import finished, quiet


def test_packages_of_reads_only_the_libraries_osv_tracks() -> None:
    technologies = [
        Technology('jQuery', '1.2.3', 0.85, 'page'),
        Technology('jQuery', '1.2.3', 0.85, 'page'),
        Technology('Bootstrap', '3.3.0', 0.8, 'page'),
        Technology('Angular', '15.0.0', 0.95, 'page'),
        Technology('React', None, 0.7, 'page'),
        Technology('nginx', '1.25.3', 0.9, 'server'),
    ]

    found = packages_of(technologies)

    assert {(package.ecosystem, package.name, package.version) for package in found} == {('npm', 'jquery', '1.2.3'), ('npm', 'bootstrap', '3.3.0'), ('npm', '@angular/core', '15.0.0')}


def test_no_known_library_asks_osv_dev_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request)

        return httpx.Response(200, json={'results': []})

    monkeypatch.setattr(dependency_check, 'osv_client', lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer)))

    found = asyncio.run(library_checks([Technology('React', '18.2.0', 0.7, 'page')]))

    assert found == [] and asked == []


def test_a_vulnerable_version_is_a_suspected_lead(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith('/querybatch'):
            queries = json.loads(request.content)['queries']

            return httpx.Response(200, json={'results': [{'vulns': [{'id': 'GHSA-jquery'}]} if item['package']['name'] == 'jquery' else {} for item in queries]})

        return httpx.Response(200, json={
            'id': 'GHSA-jquery', 'summary': 'Cross-site scripting', 'database_specific': {'severity': 'HIGH'},
            'affected': [{'package': {'ecosystem': 'npm', 'name': 'jquery'}, 'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '3.5.0'}]}]}],
        })

    monkeypatch.setattr(dependency_check, 'osv_client', lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer)))

    found = asyncio.run(library_checks([Technology('jQuery', '1.2.3', 0.85, 'page'), Technology('Bootstrap', '3.3.0', 0.8, 'page')]))

    assert len(found) == 1 and found[0].suspected and found[0].state == 'bad'
    assert 'jquery' in found[0].id and '1.2.3' in found[0].id


def test_a_vulnerable_angular_version_is_also_a_suspected_lead(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith('/querybatch'):
            queries = json.loads(request.content)['queries']

            return httpx.Response(200, json={'results': [{'vulns': [{'id': 'GHSA-angular'}]} if item['package']['name'] == '@angular/core' else {} for item in queries]})

        return httpx.Response(200, json={
            'id': 'GHSA-angular', 'summary': 'Prototype pollution', 'database_specific': {'severity': 'MODERATE'},
            'affected': [{'package': {'ecosystem': 'npm', 'name': '@angular/core'}, 'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '15.1.0'}]}]}],
        })

    monkeypatch.setattr(dependency_check, 'osv_client', lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer)))

    found = asyncio.run(library_checks([Technology('Angular', '15.0.0', 0.95, 'page')]))

    assert len(found) == 1 and found[0].suspected and '@angular/core' in found[0].title and '15.0.0' in found[0].title


def test_osv_dev_unreachable_is_empty_not_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    monkeypatch.setattr(dependency_check, 'osv_client', lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer)))

    assert asyncio.run(library_checks([Technology('jQuery', '1.2.3', 0.85, 'page')])) == []


def served(lab: Lab, request: web.Request) -> web.Response:
    return web.Response(text='<html><head><script src="/jquery-1.2.3.min.js"></script></head><body>Hi</body></html>', content_type='text/html')


def test_a_recon_run_flags_a_vulnerable_library_it_finds_on_the_page(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """
    A real recon run reads jQuery's version from the page and reports
    OSV.dev's advisory for it as a suspected lead, beside the header
    checks `web` already made.
    """

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith('/querybatch'):
            queries = json.loads(request.content)['queries']

            return httpx.Response(200, json={'results': [{'vulns': [{'id': 'GHSA-jquery'}]} if item['package']['name'] == 'jquery' else {} for item in queries]})

        return httpx.Response(200, json={
            'id': 'GHSA-jquery', 'summary': 'Cross-site scripting', 'database_specific': {'severity': 'HIGH'},
            'affected': [{'package': {'ecosystem': 'npm', 'name': 'jquery'}, 'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '3.5.0'}]}]}],
        })

    monkeypatch.setattr(dependency_check, 'osv_client', lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer)))
    client.patch('/api/v1/workspace', json={'name': 'Local', 'target_domain': '127.0.0.1'})
    quiet(client)

    with serving(Lab(mode='plain'), served) as lab:
        base = f'{workspace_url()}/recon'
        port = httpx.URL(lab.url).port
        run = finished(client, base, client.post(base, json={'host': f'127.0.0.1:{port}'}).json()['id'])

    assert run['status'] == 'completed', run
    library = next((check for check in run['checks'] if check['id'].startswith('library:')), None)

    assert library is not None and library['suspected'] and 'jquery' in library['id']
