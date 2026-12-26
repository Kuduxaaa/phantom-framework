"""
Known vulnerabilities of the software versions seen on a target
(`docs/guides/findings.md`, "Versions seen on a target").

The versions are those the inventory recorded from response headers and
pages. NVD is asked for a product's records, by its name only, and the
ranges are compared here (`app.core.findings.technologies`). One product
version is one suspected finding with all its CVEs. Nothing is sent to
the target, and a lookup that fails is an error, never an empty result.
"""

import asyncio
import time

from typing import Any, Dict, FrozenSet, List, Optional, Tuple

import httpx

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.core.assets.types import AssetType, RelationKind
from app.core.exceptions import InvalidStateError
from app.core.findings.technologies import PRODUCTS, Known, exact, known_in
from app.models.asset_graph import AssetRelation
from app.models.research_asset import ResearchAsset


NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

PAGE = 2_000

MAX_PAGES = 5

TIMEOUT = 60.0

FRESH = 86_400

LISTED = 20

OUTDATED_CWE = 'CWE-1395'

RECORDS: Dict[str, Tuple[float, List[Dict[str, Any]]]] = {}
"""
NVD's records of a product and when they were read; kept for a day.
"""


Seen = Tuple[str, str, str, str]
"""
Asset key, name, version as shown and what showed it.
"""


def nvd_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False)


async def versions_on(session: AsyncSession, identifier: str) -> List[Seen]:
    """
    Software with a version the inventory recorded on this target.
    """

    host, software = aliased(ResearchAsset), aliased(ResearchAsset)
    name = identifier.strip().lower()
    where = host.host.endswith(name[1:], autoescape=True) if name.startswith('*.') else host.host == name
    rows = await session.execute(
        select(software.key, software.value, AssetRelation.details)
        .join(host, host.id == AssetRelation.source_asset_id)
        .join(software, software.id == AssetRelation.target_asset_id)
        .where(AssetRelation.relation == RelationKind.USES.value, software.asset_type == AssetType.TECHNOLOGY.value, where)
        .order_by(software.key)
    )

    return sorted({(key, value, str(details['version']), str(details.get('evidence') or 'page')) for key, value, details in rows if (details or {}).get('version')})


async def records_of(client: httpx.AsyncClient, product: str) -> List[Dict[str, Any]]:
    """
    Every NVD record of one product.

    Raises:
        httpx.HTTPError, ValueError: NVD could not answer in full.
    """

    kept = RECORDS.get(product)

    if kept is not None and time.monotonic() - kept[0] < FRESH:
        return kept[1]

    found: List[Dict[str, Any]] = []

    for _page in range(MAX_PAGES):
        answer = await client.get(NVD, params={'virtualMatchString': f'cpe:2.3:a:{product}', 'resultsPerPage': PAGE, 'startIndex': len(found)})
        answer.raise_for_status()
        body = answer.json()
        found += body['vulnerabilities']

        if len(found) >= int(body['totalResults']):
            break

        if not body['vulnerabilities']:
            raise ValueError('NVD stopped before the end')
    else:
        raise ValueError('NVD has too many records')

    RECORDS[product] = (time.monotonic(), found)

    return found


def row_of(target: str, seen: Seen, known: List[Known], exploited: FrozenSet[str]) -> Dict[str, Any]:
    """
    The finding of one product version.
    """

    _key, name, version, evidence = seen
    first = sorted(known, key=lambda item: item.cve_id not in exploited)
    lines = [
        f'- **{item.cve_id}** ({item.severity if item.severity != "none" else "not rated"}{f", {item.score:g}" if item.score else ""}{", known to be exploited" if item.cve_id in exploited else ""}{", only with certain platforms or products" if item.partly else ""}): {item.summary}'
        for item in first[:LISTED]
    ]
    more = f'\n\nAnd {len(known) - LISTED} more, less severe.' if len(known) > LISTED else ''
    where = 'The page' if evidence in ('page', 'generator') else f'The `{evidence}` header'
    worst = known[0].severity

    return {
        'title':       f'Known vulnerabilities in {name} {version}',
        'target':      target,
        'severity':    worst if worst != 'none' else 'info',
        'cwe_id':      OUTDATED_CWE,
        'description': f'{where} shows {name} {version}. NVD lists {len(known)} {"vulnerability" if len(known) == 1 else "vulnerabilities"} for this version. This is a version match, not a test: a distribution may have fixed them without changing the version, and some need a feature that is not in use.\n\n' + '\n'.join(lines) + more,
        'remediation': f'Update {name} to a supported release, or check that your distribution has applied the fixes.',
        'confidence':  'tentative',
        'status':      'suspected',
        **({'cve_id': known[0].cve_id} if len(known) == 1 else {}),
    }


async def version_rows(session: AsyncSession, identifier: str, exploited: FrozenSet[str]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Finding rows of the versions seen on a target, and notes on what was
    and was not checked.

    Raises:
        InvalidStateError: NVD could not answer.
    """

    seen = await versions_on(session, identifier)
    rows: List[Dict[str, Any]] = []
    checked: List[str] = []
    partial: List[str] = []
    unknown: List[str] = []

    try:
        async with nvd_client() as client:
            for item in seen:
                key, name, version, _evidence = item
                products: Optional[Tuple[str, ...]] = PRODUCTS.get(key)
                number = exact(version)

                if products is None:
                    unknown.append(f'{name} {version}')
                elif number is None:
                    partial.append(f'{name} {version}')
                else:
                    records = [record for product in products for record in await records_of(client, product)]
                    known = await asyncio.to_thread(known_in, records, products, number)
                    checked.append(f'{name} {version}')

                    if known:
                        rows.append(row_of(identifier, item, known, exploited))
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as error:
        limited = isinstance(error, httpx.HTTPStatusError) and error.response.status_code in (403, 429)

        raise InvalidStateError('NVD allows only a few questions a minute; try again in a minute' if limited else f'Could not check the versions with NVD ({error.__class__.__name__}); nothing was recorded') from error

    notes = [f'Checked {", ".join(checked)}'] if checked else []

    if partial:
        notes.append(f'Not checked, the full version is not shown: {", ".join(partial)}')

    if unknown:
        notes.append(f'Not checked, unknown to NVD here: {", ".join(unknown)}')

    return rows, notes or ['No software version has been seen on this target yet']
