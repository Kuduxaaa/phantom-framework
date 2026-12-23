"""
The built-in payload collections (`docs/guides/payloads.md`, "Built-in
lists").

Built-in lists are JSON files in `app/payloads/builtin`, shipped with
Phantom and read-only in the library, the way built-in signatures and
skills are. At startup each file is read and synced into a global
collection marked with its `builtin_key`: a new file becomes a
collection, a changed file replaces that collection's items and
metadata, and an unchanged file (same content checksum) nothing. A file
that is gone removes its collection. The user's choice to hide (archive)
a built-in is never touched.

A database without the payload tables (a migration not applied yet) is
logged and skipped, so a running backend that reloads new code does not
break.
"""

import hashlib
import json

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.exc import OperationalError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.core.payloads.limits import MAX_ITEMS_PER_COLLECTION
from app.models import CollectionOrigin, PayloadActor, PayloadCollection, PayloadSource
from app.repositories import PayloadCollectionRepository, PayloadItemRepository
from app.services.base import BaseService
from app.services.payloads.writer import ItemWriter, Provenance
from app.utils.logger import logger


BUILTIN_DIR = Path(__file__).resolve().parents[2] / 'payloads' / 'builtin'

PATTERN = '*.json'


@dataclass
class BuiltinList:
    """
    One parsed built-in list file.

    Attributes:
        key: Stable identifier (the file stem).
        name: Collection name.
        category: Collection category.
        purpose: One-line description of what the list is for.
        values: The payload values, in file order.
        checksum: SHA-256 of the canonical content.
    """

    key:      str
    name:     str
    category: Optional[str]
    purpose:  Optional[str]
    values:   List[str]
    checksum: str


@dataclass
class SeedResult:
    """
    What a sync did.
    """

    created:   List[str] = field(default_factory=list)
    updated:   List[str] = field(default_factory=list)
    unchanged: List[str] = field(default_factory=list)
    removed:   List[str] = field(default_factory=list)
    failed:    List[str] = field(default_factory=list)


def _checksum(name: str, category: str, purpose: str, values: List[str]) -> str:
    """
    A stable hash of a list's content, so unchanged files re-sync nothing.
    """

    canonical = json.dumps(
        {'name': name, 'category': category, 'purpose': purpose, 'values': values},
        ensure_ascii = False,
        sort_keys    = True,
    )

    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def parse_builtin(path: Path) -> BuiltinList:
    """
    Read and validate one built-in list file.

    Raises:
        ValueError: The file is not a valid list.
    """

    document: Any = json.loads(path.read_text(encoding='utf-8'))

    if not isinstance(document, dict):
        raise ValueError('not an object')

    name = str(document.get('name') or '').strip()
    category = str(document.get('category') or '').strip().lower()
    purpose = str(document.get('purpose') or '').strip()
    values = document.get('values')

    if not name:
        raise ValueError('missing name')

    if not isinstance(values, list) or not values or not all(isinstance(value, str) for value in values):
        raise ValueError('values must be a non-empty list of strings')

    if len(values) > MAX_ITEMS_PER_COLLECTION:
        raise ValueError('too many values')

    return BuiltinList(
        key      = path.stem,
        name     = name,
        category = category or None,
        purpose  = purpose or None,
        values   = values,
        checksum = _checksum(name, category, purpose, values),
    )


class BuiltinPayloadSeeder(BaseService):
    """
    Brings the built-in payload collections in line with the files.
    """

    @property
    def collections(self) -> PayloadCollectionRepository:
        """
        Collection repository of this unit of work.
        """

        return PayloadCollectionRepository(self.session)

    @property
    def items(self) -> PayloadItemRepository:
        """
        Item repository of this unit of work.
        """

        return PayloadItemRepository(self.session)

    async def _existing(self) -> Dict[str, PayloadCollection]:
        """
        The built-in collections already stored, by key.
        """

        rows = await self.session.execute(
            select(PayloadCollection).where(PayloadCollection.builtin_key.is_not(None))
        )

        return {collection.builtin_key: collection for collection in rows.scalars().all()}

    async def _write_items(self, collection: PayloadCollection, values: List[str]) -> None:
        """
        Replace a collection's items with the list's values.
        """

        await self.items.clear(collection.id)
        await self.collections.set_totals(collection.id, 0, 0)
        await ItemWriter(self.collections, self.items).add(
            collection,
            values,
            Provenance(source=PayloadSource.IMPORT, actor=PayloadActor.USER, ref=f'{collection.builtin_key}.json'),
        )

    async def sync(self, directory: Path = BUILTIN_DIR) -> SeedResult:
        """
        Sync every built-in list file.

        Args:
            directory: Directory of the list files.

        Returns:
            What changed.
        """

        result = SeedResult()
        existing = await self._existing()
        seen = set()

        for path in sorted(directory.glob(PATTERN)) if directory.is_dir() else []:
            try:
                document = parse_builtin(path)

            except (ValueError, json.JSONDecodeError) as error:
                seen.add(path.stem)
                result.failed.append(f'{path.name}: {error}')

                continue

            if document.key in seen:
                result.failed.append(f'{path.name}: duplicate key')

                continue

            seen.add(document.key)
            collection = existing.get(document.key)

            if collection is None:
                collection = await self.collections.create({
                    'vault_id':         None,
                    'name':             document.name,
                    'description':      document.purpose,
                    'category':         document.category,
                    'tags':             [],
                    'origin':           CollectionOrigin.MANUAL,
                    'source_ref':       document.key,
                    'actor':            PayloadActor.USER,
                    'builtin_key':      document.key,
                    'builtin_checksum': document.checksum,
                })

                await self._write_items(collection, document.values)
                result.created.append(document.key)

                continue

            if collection.builtin_checksum == document.checksum:
                result.unchanged.append(document.key)

                continue

            await self.collections.update(collection, {
                'name':             document.name,
                'description':      document.purpose,
                'category':         document.category,
                'builtin_checksum': document.checksum,
            })

            await self._write_items(collection, document.values)
            result.updated.append(document.key)

        for key, collection in existing.items():
            if key not in seen and seen:
                await self.collections.delete(collection)
                result.removed.append(key)

        await self.commit()

        return result


async def sync_builtin_payloads(
    session_factory: async_sessionmaker[AsyncSession],
    bus:             EventBus,
    directory:       Optional[Path] = None,
) -> Optional[SeedResult]:
    """
    Sync the built-in payload collections at startup, never failing it.

    Args:
        session_factory: Database session factory.
        bus: Event bus.
        directory: Directory of the files (the shipped lists by default).

    Returns:
        What changed, or None when the payload tables do not exist yet.
    """

    try:
        async with session_factory() as session:
            result = await BuiltinPayloadSeeder(session, bus).sync(directory or BUILTIN_DIR)

    except (OperationalError, ProgrammingError) as error:
        logger.warning('Built-in payloads not synced (apply the payloads migration): %s', str(error).splitlines()[0])

        return None

    for line in result.failed:
        logger.warning('Built-in payload list skipped: %s', line)

    logger.info(
        'Synced built-in payloads: %d new, %d updated, %d unchanged, %d removed',
        len(result.created), len(result.updated), len(result.unchanged), len(result.removed),
    )

    return result
