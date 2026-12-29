"""
Back up or restore a whole Phantom installation (`docs/reference/backup.md`).

Run from the backend directory:

    python -m scripts.backup create [--output FILE] [--no-ca]
    python -m scripts.backup verify FILE
    python -m scripts.backup restore FILE [--replace]

`create` works while Phantom runs. Stop Phantom before `restore`; start it
again afterwards and pending migrations are applied as usual.
"""

import argparse
import sqlite3
import sys

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.config import Settings
from app.core.backup import Locations, create_backup, read_only, restore_backup, sqlite_path, verify
from app.core.exceptions import InvalidStateError, InvalidValueError


def locations(settings: Settings) -> Locations:
    """
    Where this installation keeps its data.
    """

    return Locations(
        database   = sqlite_path(settings.DATABASE_URL),
        files      = Path(settings.FILES_DIR),
        config_key = Path(settings.CONFIG_KEY_FILE),
        ca         = Path(settings.PROXY_CA_DIR),
        plugins    = Path(settings.PLUGINS_DIR),
    )


def revision(database: Path) -> Optional[str]:
    """
    The migration the database is at, None when unknown.
    """

    try:
        with closing(read_only(database)) as connection:
            row = connection.execute('SELECT version_num FROM alembic_version').fetchone()

    except sqlite3.Error:
        return None

    return row[0] if row else None


def main() -> int:
    """
    Run one command.

    Returns:
        Process exit code.
    """

    parser = argparse.ArgumentParser(description='Back up or restore a Phantom installation.')
    commands = parser.add_subparsers(dest='command', required=True)

    create = commands.add_parser('create', help='write a backup archive (safe while Phantom runs)')
    create.add_argument('--output', type=Path, help='archive to write (default: phantom-backup-<time>.tar.gz here)')
    create.add_argument('--no-ca', action='store_true', help='leave the interception CA out')

    check = commands.add_parser('verify', help='check an archive without restoring it')
    check.add_argument('archive', type=Path)

    restore = commands.add_parser('restore', help='restore an archive (stop Phantom first)')
    restore.add_argument('archive', type=Path)
    restore.add_argument('--replace', action='store_true', help='move existing data aside instead of refusing')

    options = parser.parse_args()
    settings = Settings()

    try:
        if options.command == 'create':
            where = locations(settings)
            stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
            output = options.output or Path(f'phantom-backup-{stamp}.tar.gz')
            manifest = create_backup(where, output, settings.VERSION, revision(where.database), with_ca=not options.no_ca)

            print(f'Backup written to {output} ({len(manifest.members)} files, migration {manifest.revision or "unknown"}).')
            print('It holds captured secrets and the configuration key: keep it as safe as the installation.')

            if settings.PHANTOM_CONFIG_KEY is not None:
                print('PHANTOM_CONFIG_KEY is set in the environment and is NOT in the backup: keep a copy, or encrypted credentials cannot be read after a restore.')

        elif options.command == 'verify':
            manifest = verify(options.archive)

            print(f'Backup is intact: {len(manifest.members)} files, Phantom {manifest.version}, migration {manifest.revision or "unknown"}, written {manifest.created_at}.')

        else:
            manifest, moved = restore_backup(options.archive, locations(settings), replace=options.replace)

            print(f'Restored {len(manifest.members)} files from a backup of {manifest.created_at} (Phantom {manifest.version}).')

            for path in moved:
                print(f'Existing data moved aside: {path}')

            print('Start Phantom; pending migrations are applied on start.')

    except (InvalidValueError, InvalidStateError) as error:
        print(f'backup: {error.message}', file=sys.stderr)

        return 1

    return 0


if __name__ == '__main__':
    sys.exit(main())
