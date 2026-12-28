"""
Packages named by a bill of materials (`docs/guides/findings.md`,
"Dependencies"): CycloneDX and SPDX, both JSON. Which one it is, is read
from the text. Only a component that carries a package URL can be
matched to an OSV ecosystem, so one without is left out rather than
guessed at.
"""

import json
import re

from typing import Any, Dict, List, Optional
from urllib.parse import unquote

from app.core.findings.formats.lockfiles import Package, PURL


ECOSYSTEM = {kind: ecosystem for ecosystem, kind in PURL.items()}

PURL_RE = re.compile(r'^pkg:([A-Za-z][A-Za-z0-9.+-]*)/(.+)$', re.I)


def package_of_purl(purl: str) -> Optional[Package]:
    """
    The package a purl names, in its OSV ecosystem, or `None` for a
    type Phantom does not match to one or a purl it cannot parse.
    """

    if not (match := PURL_RE.match(purl.strip())):
        return None

    kind, rest = match.groups()

    if (ecosystem := ECOSYSTEM.get(kind.lower())) is None:
        return None

    path, _, version = rest.split('#', 1)[0].split('?', 1)[0].rpartition('@')

    if not version:
        return None

    namespace, _, name = path.rpartition('/')
    name, namespace, version = unquote(name), unquote(namespace), unquote(version)

    if not name:
        return None

    if not namespace:
        full_name = name
    elif kind.lower() == 'maven':
        full_name = f'{namespace}:{name}'
    else:
        full_name = f'{namespace}/{name}'

    return Package(ecosystem, full_name, version)


def package_of(item: Dict[str, Any]) -> Optional[Package]:
    """
    The package a CycloneDX component or SPDX package names, from its
    own `purl` field or, for SPDX, an `externalRefs` entry of type
    `purl`.
    """

    purl = item.get('purl')

    if not purl:
        for ref in item.get('externalRefs') or []:
            if str(ref.get('referenceType', '')).lower() == 'purl':
                purl = ref.get('referenceLocator')
                break

    return package_of_purl(str(purl)) if purl else None


def packages_of_sbom(text: str) -> List[Package]:
    """
    The distinct packages of a CycloneDX or SPDX bill of materials that
    carry a package URL Phantom can match to an OSV ecosystem.

    Raises:
        ValueError: Not a bill of materials Phantom reads, or none of
            its packages names a package URL Phantom can match.
    """

    document = json.loads(text)

    if not isinstance(document, dict):
        raise ValueError('not a JSON object')

    if str(document.get('bomFormat', '')).lower() == 'cyclonedx':
        items = document.get('components') or []
    elif 'spdxVersion' in document:
        items = document.get('packages') or []
    else:
        raise ValueError('not a CycloneDX or SPDX bill of materials')

    found = [package for item in items if isinstance(item, dict) and (package := package_of(item)) is not None]

    if not found:
        raise ValueError('no package in the bill of materials names a package URL Phantom can match')

    return sorted(set(found))
