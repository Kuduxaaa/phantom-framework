"""
Known vulnerabilities of the packages a lock file pins or a bill of
materials names, from OSV.dev (`docs/guides/findings.md`,
"Dependencies").

Only package names and versions are sent. One package is one finding
with all its advisories, and it is tentative: the version is affected,
but nothing shows that the application reaches the weak code. A lookup
that fails is an error, never an empty result.
"""

import asyncio

from typing import Any, Dict, List, Optional, Set

import httpx

from app.core.exceptions import InvalidStateError
from app.core.findings.cve import normal_cve
from app.core.findings.formats.lockfiles import Package, packages_of
from app.core.findings.formats.sbom import packages_of_sbom


OSV = 'https://api.osv.dev/v1'

BATCH = 500

MAX_PAGES = 20

TIMEOUT = 30.0

TOGETHER = 10

SEVERITY = {'critical': 'critical', 'high': 'high', 'moderate': 'medium', 'medium': 'medium', 'low': 'low'}

ORDER = ('low', 'medium', 'high', 'critical')

COMPONENT_CWE = 'CWE-1395'


def osv_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False)


async def advisory_ids(client: httpx.AsyncClient, packages: List[Package]) -> Dict[Package, List[str]]:
    """
    Advisory ids of each affected package, every page of the answer.
    """

    found: Dict[Package, List[str]] = {}

    for start in range(0, len(packages), BATCH):
        waiting = [(package, None) for package in packages[start:start + BATCH]]

        for _page in range(MAX_PAGES):
            queries = [{'package': {'name': package.name, 'ecosystem': package.ecosystem}, 'version': package.version, **({'page_token': token} if token else {})} for package, token in waiting]
            answer = await client.post(f'{OSV}/querybatch', json={'queries': queries})
            answer.raise_for_status()
            results = answer.json()['results']

            if len(results) != len(waiting):
                raise ValueError('OSV answered for other packages')

            for (package, _token), result in zip(waiting, results):
                if ids := [item['id'] for item in (result or {}).get('vulns') or []]:
                    found.setdefault(package, []).extend(ids)

            waiting = [(package, result['next_page_token']) for (package, _token), result in zip(waiting, results) if (result or {}).get('next_page_token')]

            if not waiting:
                break
        else:
            raise ValueError('OSV has too many answers')

    return found


async def advisories(client: httpx.AsyncClient, ids: Set[str]) -> Dict[str, Dict[str, Any]]:
    turn = asyncio.Semaphore(TOGETHER)

    async def read(name: str) -> Dict[str, Any]:
        async with turn:
            answer = await client.get(f'{OSV}/vulns/{name}')
            answer.raise_for_status()

            return answer.json()

    names = sorted(ids)

    return dict(zip(names, await asyncio.gather(*map(read, names))))


def severity_of(advisory: Dict[str, Any]) -> str:
    """
    The severity the advisory's database gives; critical for a malicious
    package, medium when it gives none.
    """

    if str(advisory.get('id') or '').startswith('MAL-'):
        return 'critical'

    return SEVERITY.get(str((advisory.get('database_specific') or {}).get('severity') or '').lower(), 'medium')


def fixed_in(advisory: Dict[str, Any], package: Package) -> List[str]:
    return sorted({
        event['fixed']
        for affected in advisory.get('affected') or []
        if (affected.get('package') or {}).get('ecosystem') == package.ecosystem and str((affected.get('package') or {}).get('name')).lower() == package.name.lower()
        for span in affected.get('ranges') or [] if span.get('type') != 'GIT'
        for event in span.get('events') or [] if event.get('fixed')
    })


def distinct(known: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Advisories without the withdrawn ones and without the same one from
    a second database, those with a severity first.
    """

    kept: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    for item in sorted(known, key=lambda item: ('severity' not in (item.get('database_specific') or {}), item['id'])):
        names = {item['id'], *(item.get('aliases') or [])}

        if not item.get('withdrawn') and not names & seen:
            kept.append(item)
            seen |= names

    return kept


def row_of(package: Package, known: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """
    The finding of one package, or None when no advisory stands.
    """

    known = distinct(known)

    if not known:
        return None

    lines = []
    cves: Set[str] = set()

    for item in sorted(known, key=lambda item: -ORDER.index(severity_of(item))):
        named = sorted(filter(None, map(normal_cve, [item['id'], *(item.get('aliases') or [])])))
        fixed = fixed_in(item, package)
        cves.update(named)
        lines.append(f'- **{", ".join(named) or item["id"]}** ({severity_of(item)}): {item.get("summary") or "no summary"}. ' + (f'Fixed in {", ".join(fixed)}.' if fixed else 'No fixed version is listed.') + f' https://osv.dev/{item["id"]}')

    return {
        'title':        f'Vulnerable dependency: {package.name} {package.version}',
        'severity':     max(map(severity_of, known), key=ORDER.index),
        'affected_url': package.purl,
        'cwe_id':       COMPONENT_CWE,
        'description':  f'The lock file pins {package.name} {package.version}, which has known advisories. This is a version match: it does not show that the application reaches the weak code.\n\n' + '\n'.join(lines),
        'remediation':  f'Update {package.name} to a version in which every advisory above is fixed, or remove it if it is not used.',
        'confidence':   'tentative',
        'code':         True,
        **({'cve_id': next(iter(cves))} if len(cves) == 1 else {}),
    }


async def package_rows(packages: List[Package]) -> List[Dict[str, Any]]:
    """
    Finding rows of the affected ones among these packages.

    Raises:
        InvalidStateError: OSV.dev could not answer.
    """

    try:
        async with osv_client() as client:
            found = await advisory_ids(client, packages)
            known = await advisories(client, {name for names in found.values() for name in names})
            rows = [row_of(package, [known[name] for name in dict.fromkeys(names)]) for package, names in found.items()]
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as error:
        raise InvalidStateError(f'Could not check the packages with OSV.dev ({error.__class__.__name__}); nothing was imported') from error

    return [row for row in rows if row is not None]


async def dependency_rows(text: str) -> List[Dict[str, Any]]:
    """
    Finding rows of a lock file's affected packages.

    Raises:
        ValueError: Not a readable lock file.
        InvalidStateError: OSV.dev could not answer.
    """

    return await package_rows(packages_of(text))


async def sbom_rows(text: str) -> List[Dict[str, Any]]:
    """
    Finding rows of a bill of materials' affected packages.

    Raises:
        ValueError: Not a readable bill of materials.
        InvalidStateError: OSV.dev could not answer.
    """

    return await package_rows(packages_of_sbom(text))
