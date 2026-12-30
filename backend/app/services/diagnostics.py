"""
What a running workstation can say about itself (`docs/reference/diagnostics.md`).

Each check reads the real component: the database answers a query and
reports its migration against the code's head, the file storage is
written to and its disk measured, scan workers and background tasks are
asked whether they are alive, the proxy reports its listener. Nothing is
inferred or cached; a check that cannot run says so.
"""

import asyncio
import os
import platform
import shutil
import sys
import uuid

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text

from app.config import BACKEND_DIR
from app.runtime.container import Container
from app.utils.logger import logger


LOW_DISK_BYTES = 1024 ** 3

LOW_DISK_SHARE = 0.05


@dataclass(frozen=True)
class Check:
    """
    One diagnostic.

    Attributes:
        id: Stable key (`database`, `migrations`, `storage`, `disk`,
            `scans`, `background`, `proxy`, `safety`).
        state: `ok`, `warn`, `fail`, or `off` for a component that is
            stopped on purpose.
        detail: What was found, in words.
        facts: Values behind the detail.
    """

    id:     str
    state:  str
    detail: str
    facts:  Dict[str, Any] = field(default_factory=dict)


def migration_head() -> Optional[str]:
    """
    The newest migration the code ships, None when the scripts are missing.
    """

    try:
        script = ScriptDirectory.from_config(Config(str(BACKEND_DIR / 'alembic.ini')))

        return script.get_current_head()

    except Exception as error:
        logger.warning('Could not read the migration head: %s', error)

        return None


def storage_check(root: Path) -> Check:
    """
    Whether the file storage root takes a write, removed right after.
    """

    probe = root / f'.diagnostics-{uuid.uuid4().hex}'

    try:
        root.mkdir(parents=True, exist_ok=True)
        probe.write_bytes(b'ok')
        probe.unlink()

    except OSError as error:
        return Check('storage', 'fail', f'File storage is not writable: {error.strerror or error}', {'path': str(root)})

    return Check('storage', 'ok', 'File storage is writable', {'path': str(root)})


def disk_check(root: Path) -> Check:
    """
    Free space on the disk of the file storage.
    """

    try:
        usage = shutil.disk_usage(root if root.exists() else root.parent)

    except OSError as error:
        return Check('disk', 'fail', f'Disk space could not be read: {error.strerror or error}')

    facts = {'free_bytes': usage.free, 'total_bytes': usage.total}
    low = usage.free < LOW_DISK_BYTES or usage.free < usage.total * LOW_DISK_SHARE

    return Check('disk', 'warn' if low else 'ok', 'Disk space is low' if low else 'Disk space is sufficient', facts)


class DiagnosticsService:
    """
    Read the state of every component of a running workstation.
    """

    def __init__(self, container: Container):
        self.container = container

    @staticmethod
    async def revision(session: Any) -> Optional[str]:
        """
        The migration the database is at, None when it was never migrated.
        """

        try:
            return (await session.execute(text('SELECT version_num FROM alembic_version'))).scalar_one_or_none()

        except Exception:
            await session.rollback()

            return None

    async def database_checks(self) -> List[Check]:
        """
        The database answers, and its schema matches the code.
        """

        engine_url = self.container.settings.DATABASE_URL
        dialect = engine_url.split(':', 1)[0].split('+', 1)[0]

        try:
            async with self.container.session_factory() as session:
                await session.execute(text('SELECT 1'))
                current = await self.revision(session)

        except Exception as error:
            logger.warning('Diagnostics could not query the database: %s', error)

            return [
                Check('database', 'fail', 'The database does not answer', {'dialect': dialect}),
                Check('migrations', 'fail', 'The migration state could not be read'),
            ]

        head = await asyncio.to_thread(migration_head)
        facts = {'current': current, 'head': head}

        if head is None:
            migrations = Check('migrations', 'warn', 'The migration scripts could not be read', facts)

        elif current != head:
            migrations = Check('migrations', 'fail', 'The database schema is behind the code; run the migrations', facts)

        else:
            migrations = Check('migrations', 'ok', 'The database schema is current', facts)

        return [Check('database', 'ok', 'The database answers', {'dialect': dialect}), migrations]

    def scans_check(self) -> Check:
        """
        Scan workers alive against those configured.
        """

        facts = self.container.runner.health()

        if facts['alive'] < facts['workers']:
            return Check('scans', 'fail', f'{facts["workers"] - facts["alive"]} scan workers stopped', facts)

        return Check('scans', 'ok', 'Scan workers are running', facts)

    def background_check(self) -> Check:
        """
        The Bridge sweeper and every supervised job are alive.
        """

        facts = {'bridge_sweeper': self.container.bridge.sweeping}
        facts.update({job['name'].replace('-', '_'): job['alive'] for job in self.container.background.status()})
        stopped = [name for name, alive in facts.items() if not alive]

        if stopped:
            return Check('background', 'fail', f'Background tasks stopped: {", ".join(stopped)}', facts)

        return Check('background', 'ok', 'Background tasks are running', facts)

    def proxy_check(self) -> Check:
        """
        The proxy listener, stopped on purpose or failing.
        """

        status = self.container.proxy.status()
        facts = {'running': status.running, 'host': status.bind_host, 'port': status.bind_port}

        if status.error:
            return Check('proxy', 'fail', status.error, facts)

        if not status.running:
            return Check('proxy', 'off', 'The proxy is stopped', facts)

        return Check('proxy', 'ok', f'The proxy listens on {status.bind_host}:{status.bind_port}', facts)

    def safety_check(self) -> Check:
        """
        Whether the emergency stop is on.
        """

        state = self.container.safety.read()

        if state['halted']:
            return Check('safety', 'warn', 'The emergency stop is on: no active work is sent', {'since': state['since'], 'reason': state['reason']})

        return Check('safety', 'ok', 'Active work is allowed', {})

    async def report(self) -> Dict[str, Any]:
        """
        Every check, with the product and runtime it ran on.

        Returns:
            `{version, python, platform, state, checks}`; `state` is the
            worst check state (`off` counts as ok).
        """

        root = Path(self.container.settings.FILES_DIR)
        checks = await self.database_checks()
        checks += await asyncio.to_thread(lambda: [storage_check(root), disk_check(root)])
        checks += [self.scans_check(), self.background_check(), self.proxy_check(), self.safety_check()]
        states = {check.state for check in checks}

        return {
            'version':  self.container.settings.VERSION,
            'python':   sys.version.split()[0],
            'platform': f'{platform.system()} {platform.release()}',
            'pid':      os.getpid(),
            'state':    'fail' if 'fail' in states else 'warn' if 'warn' in states else 'ok',
            'checks':   [asdict(check) for check in checks],
        }
