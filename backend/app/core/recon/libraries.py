"""
Common client-side libraries OSV.dev also tracks under their npm
package, read from the exact version the page itself shows.

A match is the same tentative lead a lock file's own version gives: it
shows the version is affected, not that the page reaches the weak
code. OSV.dev unreachable is treated the same as a step that learned
nothing, never as a certainty either way.
"""

from typing import Dict, List

from app.core.assets.fingerprints import Technology
from app.core.exceptions import InvalidStateError
from app.core.findings.formats.lockfiles import Package
from app.core.recon.checks import Check
from app.services.dependency_check import package_rows


NPM_NAMES: Dict[str, str] = {
    'jQuery':    'jquery',
    'Bootstrap': 'bootstrap',
    'Angular':   '@angular/core',
}
"""
Common web libraries Phantom's own fingerprinting reads an exact
version for, and the npm package OSV.dev tracks the same published
code's advisories under.
"""


def packages_of(technologies: List[Technology]) -> List[Package]:
    """
    The detected technologies OSV.dev can be asked about, each as the
    npm package it is published under; one with no version read from
    the page, or already asked about, is left out.
    """

    found: List[Package] = []
    seen = set()

    for item in technologies:
        name = NPM_NAMES.get(item.name)

        if name and item.version and name not in seen:
            found.append(Package('npm', name, item.version))
            seen.add(name)

    return found


async def library_checks(technologies: List[Technology]) -> List[Check]:
    """
    A suspected lead for each detected library whose exact version
    OSV.dev lists advisories for. Empty, never raised, when none of
    the technologies found are one OSV.dev can be asked about, or when
    OSV.dev could not be reached.
    """

    packages = packages_of(technologies)

    if not packages:
        return []

    try:
        rows = await package_rows(packages)

    except InvalidStateError:
        return []

    return [Check(f'library:{row["affected_url"]}', row['title'], 'bad', row['description'], row['severity'], row['cwe_id'], row['remediation'], suspected=True) for row in rows]
