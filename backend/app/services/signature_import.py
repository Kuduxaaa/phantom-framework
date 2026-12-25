"""
Import of Nuclei HTTP templates into the signature library.

Every template is converted (`app/core/signatures/nuclei.py`) or left out
with a reason; a dry run and the import read a file the same way.
"""

import asyncio
import io
import zipfile

from collections import Counter
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Dict, Iterator, List, Tuple

from app.core.exceptions import InvalidValueError, PayloadTooLargeError
from app.core.signatures.nuclei import Converted, Refused, convert
from app.models import SignatureSource
from app.repositories import SignatureRepository
from app.schemas.signature import ImportedTemplate, RefusedExample, RefusedTemplates, SignatureImportResult
from app.services.base import BaseService
from app.services.signature_history import keep
from app.services.signature_service import columns_from_definition


CATEGORY = 'nuclei'

MAX_UPLOAD = 50 * 1024 * 1024

MAX_TEMPLATE = 500_000

MAX_TOTAL = 200 * 1024 * 1024

MAX_FILES = 20_000

MAX_EXAMPLES = 5

MAX_LISTED = 200


@dataclass
class Reading:
    """
    What an uploaded file holds.
    """

    files:    int = 0
    found:    Dict[str, Converted] = field(default_factory=dict)
    refused:  Counter = field(default_factory=Counter)
    examples: Dict[str, List[RefusedExample]] = field(default_factory=dict)

    def refuse(self, path: str, reason: str, detail: str = '') -> None:
        self.refused[reason] += 1

        if len(self.examples.setdefault(reason, [])) < MAX_EXAMPLES:
            self.examples[reason].append(RefusedExample(path=path[-200:], detail=detail))


def is_template(path: str) -> bool:
    """
    Whether a file of an archive can be a template: YAML that is not
    under a hidden folder, such as a repository's own workflows.
    """

    parts = PurePosixPath(path).parts

    return path.lower().endswith(('.yaml', '.yml')) and not any(part.startswith('.') or part == '__MACOSX' for part in parts)


def texts(name: str, data: bytes) -> Iterator[Tuple[str, bytes]]:
    """
    The templates of an upload, one file or a zip archive.

    Raises:
        InvalidValueError: It is neither, or holds no template.
        PayloadTooLargeError: It is larger than the limits.
    """

    if len(data) > MAX_UPLOAD:
        raise PayloadTooLargeError(f'The file is larger than {MAX_UPLOAD // 1024 // 1024} MB')

    if not data.startswith(b'PK'):
        if not name.lower().endswith(('.yaml', '.yml')):
            raise InvalidValueError('Choose a .yaml template or a .zip of templates')

        yield name, data

        return

    try:
        archive = zipfile.ZipFile(io.BytesIO(data))

    except zipfile.BadZipFile as error:
        raise InvalidValueError('The archive cannot be read') from error

    members = [item for item in archive.infolist() if not item.is_dir() and is_template(item.filename)]

    if not members:
        raise InvalidValueError('The archive holds no .yaml templates')

    if len(members) > MAX_FILES:
        raise PayloadTooLargeError(f'The archive holds more than {MAX_FILES:,} templates')

    total = 0

    for member in members:
        try:
            with archive.open(member) as source:
                content = source.read(MAX_TEMPLATE + 1)

        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError) as error:
            raise InvalidValueError(f'{member.filename[-200:]} in the archive cannot be read') from error

        total += len(content)

        if total > MAX_TOTAL:
            raise PayloadTooLargeError('The archive is too large once unpacked')

        yield member.filename, content


def read(name: str, data: bytes) -> Reading:
    """
    Convert every template of an upload.
    """

    reading = Reading()

    for path, content in texts(name, data):
        reading.files += 1

        if len(content) > MAX_TEMPLATE:
            reading.refuse(path, 'Larger than 500 KB')
            continue

        try:
            converted = convert(content.decode('utf-8-sig'))

        except UnicodeDecodeError:
            reading.refuse(path, 'Not a readable YAML template')
            continue

        except Refused as refusal:
            reading.refuse(path, str(refusal), refusal.detail)
            continue

        if converted.identifier in reading.found:
            reading.refuse(path, 'Its id is in the file twice', converted.identifier)
            continue

        reading.found[converted.identifier] = converted

    return reading


class SignatureImportService(BaseService):
    """
    Bring Nuclei templates into the library.
    """

    async def run(self, name: str, data: bytes, dry_run: bool, active: bool) -> SignatureImportResult:
        """
        Read an upload and store what Phantom can run.

        A template imported before is updated in place and keeps whether
        it is on; its earlier text stays in its history. One whose id
        belongs to another signature is left out.

        Args:
            name: File name of the upload.
            data: Its bytes.
            dry_run: Say what would happen and store nothing.
            active: Turn new templates on, except the quiet ones.

        Returns:
            Counts, reasons and the first templates.
        """

        reading = await asyncio.to_thread(read, name, data)
        repository = SignatureRepository(self.session)
        known = {item.signature_id: item for item in await repository.list()} if reading.found else {}
        counts: Counter = Counter()
        listed: List[ImportedTemplate] = []

        for identifier, converted in reading.found.items():
            existing = known.get(identifier)

            if existing is not None and (existing.category != CATEGORY or existing.source != SignatureSource.USER):
                reading.refuse(identifier, 'Another signature has its id', identifier)
                continue

            state = 'new' if existing is None else 'unchanged' if existing.template == converted.template else 'changed'
            on = active and not converted.quiet if existing is None else existing.is_active
            values = {**columns_from_definition(converted.definition, CATEGORY), 'template': converted.template}

            counts[state] += 1
            counts['quiet'] += state == 'new' and converted.quiet
            counts['requests'] += converted.requests if on and state != 'unchanged' else 0

            if len(listed) < MAX_LISTED:
                listed.append(ImportedTemplate(id=identifier, name=values['name'], severity=values['severity'], state=state, requests=converted.requests, quiet=converted.quiet))

            if dry_run or state == 'unchanged':
                continue

            if existing is None:
                await repository.create({**values, 'source': SignatureSource.USER, 'is_active': on})

            else:
                await keep(self.session, existing, converted.template)
                await repository.update(existing, values)

        if not dry_run:
            await self.commit()

            if counts['new'] or counts['changed']:
                await self.announce('signatures.changed', {'action': 'import', 'count': counts['new'] + counts['changed']})

        return SignatureImportResult(
            dry_run   = dry_run,
            files     = reading.files,
            added     = counts['new'],
            changed   = counts['changed'],
            unchanged = counts['unchanged'],
            quiet     = counts['quiet'],
            requests  = counts['requests'],
            skipped   = sum(reading.refused.values()),
            refused   = [RefusedTemplates(reason=reason, count=count, examples=reading.examples[reason]) for reason, count in reading.refused.most_common()],
            templates = listed,
        )
