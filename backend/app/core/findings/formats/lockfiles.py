"""
Packages pinned by a lock file (`docs/guides/findings.md`,
"Dependencies"): npm, Composer, Poetry, uv, Cargo and pinned
`requirements.txt`. Which one it is, is read from the text. Nothing is
installed or run. Packages that come from a folder or a repository are
left out: a registry's advisories do not describe them.
"""

import json
import re
import tomllib

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List
from urllib.parse import quote


PINNED = re.compile(r'^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)\s*(?:[;\\#].*)?$')

PURL = {'npm': 'npm', 'PyPI': 'pypi', 'Packagist': 'composer', 'crates.io': 'cargo', 'Go': 'golang', 'Maven': 'maven', 'RubyGems': 'gem', 'NuGet': 'nuget'}
"""
OSV's ecosystem name for each package URL type this reads. A lock file
only ever pins the first four; a bill of materials (`formats/sbom.py`)
can also carry the rest.
"""


@dataclass(frozen=True, order=True)
class Package:
    """
    One package at one version, in the ecosystem's OSV name.
    """

    ecosystem: str
    name:      str
    version:   str

    @property
    def purl(self) -> str:
        return f'pkg:{PURL[self.ecosystem]}/{quote(self.name, safe="/")}@{quote(self.version, safe="+")}'


def npm(document: Dict[str, Any]) -> Iterable[Package]:
    for path, item in (document.get('packages') or {}).items():
        if 'node_modules/' in path and isinstance(item, dict) and item.get('version') and not item.get('link') and re.match(r'https?://|$', str(item.get('resolved') or '')):
            yield Package('npm', item.get('name') or path.rpartition('node_modules/')[2], str(item['version']))

    if not document.get('packages'):
        yield from npm_nested(document.get('dependencies') or {})


def npm_nested(entries: Dict[str, Any]) -> Iterable[Package]:
    """
    The tree of a version 1 lock file.
    """

    for name, item in entries.items():
        if not isinstance(item, dict):
            continue

        if re.match(r'\d', str(item.get('version') or '')):
            yield Package('npm', name, str(item['version']))

        yield from npm_nested(item.get('dependencies') or {})


def composer(document: Dict[str, Any]) -> Iterable[Package]:
    for item in [*(document.get('packages') or []), *(document.get('packages-dev') or [])]:
        if item.get('name') and re.match(r'v?\d', str(item.get('version') or '')):
            yield Package('Packagist', item['name'], str(item['version']).removeprefix('v'))


def toml_packages(document: Dict[str, Any]) -> Iterable[Package]:
    """
    Cargo names its registry in `source`; Poetry and uv lock PyPI.
    """

    cargo = 'metadata' not in document and 'requires-python' not in document and isinstance(document.get('version'), int)

    for item in document['package']:
        source = item.get('source')

        if not item.get('name') or not item.get('version'):
            continue

        if cargo:
            if str(source or '').startswith('registry+'):
                yield Package('crates.io', item['name'], str(item['version']))

        elif not isinstance(source, dict) or 'registry' in source or source.get('type') == 'legacy':
            yield Package('PyPI', item['name'], str(item['version']))


def packages_of(text: str) -> List[Package]:
    """
    The distinct packages of a lock file.

    Raises:
        ValueError: Not a lock file Phantom reads, or it pins nothing.
    """

    found: List[Package] = []

    if text.lstrip().startswith('{'):
        document = json.loads(text)

        if 'lockfileVersion' in document:
            found = list(npm(document))
        elif isinstance(document.get('packages'), list):
            found = list(composer(document))
    elif re.search(r'^\[\[package\]\]', text, re.M):
        found = list(toml_packages(tomllib.loads(text)))
    else:
        found = [Package('PyPI', match.group(1), match.group(2)) for line in text.splitlines() if (match := PINNED.match(line))]

    if not found:
        raise ValueError('no pinned packages found; use package-lock.json, composer.lock, poetry.lock, uv.lock, Cargo.lock or a requirements.txt with exact versions')

    return sorted(set(found))
