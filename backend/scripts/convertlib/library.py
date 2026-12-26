"""
Where a converted signature belongs among the built-in ones: by topic
under `backend/templates/community`, CVEs by year.
"""

import re

from pathlib import Path, PurePosixPath
from typing import Set

import yaml

from app.core.signatures.parser import LOADER
from app.services.signature_service import COMMUNITY


ACTIVE = ('xss', 'sqli', 'lfi', 'rce', 'ssrf', 'xxe', 'ssti', 'traversal')

JAELES = {
    'probe':     'technologies',
    'mics':      'miscellaneous',
    'fuzz':      'fuzzing',
    'sensitive': 'exposure/files',
}

NOTICE = """The signatures in this folder are converted from templates by other authors,
named in each file's `author:` where the original names one. They keep the
MIT License of the originals:

- `imported-from: nuclei`: nuclei-templates,
  https://github.com/projectdiscovery/nuclei-templates
  Copyright (c) 2025 ProjectDiscovery, Inc.
- `imported-from: jaeles`: jaeles-signatures,
  https://github.com/jaeles-project/jaeles-signatures
  by @j3ssiejjj and contributors, released under the MIT License

"""


def own_ids(templates: Path) -> Set[str]:
    """
    The ids of Phantom's own built-in signatures.
    """

    return {
        str(yaml.load(path.read_text('utf-8'), Loader=LOADER)['id'])
        for path in templates.rglob('*.yaml') if path.relative_to(templates).parts[0] != COMMUNITY
    }


def place(name: str, identifier: str, template: str) -> str:
    """
    The path of a signature under the community folder.

    Args:
        name: Path of its original in the source folder.
        identifier: Its id.
        template: The converted signature.
    """

    parts = PurePosixPath(name).parts

    if 'http' in parts and not identifier.startswith('jaeles-'):
        inside = parts[parts.index('http') + 1:]

        return '/'.join(('exposure', *inside[1:]) if inside[0] == 'exposures' else inside)

    file = f'{re.sub(r"[.]ya?ml$", "", identifier)}.yaml'
    cve = re.search(r'^  cve-id: CVE-(\d{4})-', template, re.MULTILINE)
    folder = next((JAELES[part] for part in parts if part in JAELES), None)
    words = set(re.split(r'[^a-z]+', identifier))

    if cve and folder is None:
        return f'cves/{cve.group(1)}/{file}'

    if 'takeover' in words:
        return f'takeovers/{file}'

    if 'passives' in parts:
        return f'exposure/{"pages" if "-passives-" in identifier else "tokens"}/{file}'

    if folder:
        return f'{folder}/{file}'

    return f'{"vulnerabilities/other" if words & set(ACTIVE) else "misconfiguration"}/{file}'
