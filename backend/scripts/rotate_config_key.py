"""
Re-encrypt every stored secret with the current configuration key
(`docs/reference/config-key.md`).

    PHANTOM_CONFIG_KEY=<new key> PHANTOM_CONFIG_KEY_PREVIOUS=<old key> \\
        python -m scripts.rotate_config_key

Every value encrypted at rest is decrypted with whichever key (the
current one or a previous one) encrypted it and written again with the
current key, in one transaction: provider API keys and other encrypted
settings, bug bounty tokens, session accounts, tracker, Slack and Linear
tokens, webhook secrets, SMTP passwords and Splunk tokens, passive
provider keys and the upstream proxy password. Nothing is written when any value cannot be
decrypted with the keys given; the script says which. Afterwards the old
keys can be removed from PHANTOM_CONFIG_KEY_PREVIOUS. `--check` only
reports what would be rotated.
"""

import argparse
import asyncio
import sys

from typing import Any, Callable, Dict, List, Tuple

from cryptography.fernet import InvalidToken, MultiFernet
from sqlalchemy import select
from sqlalchemy.orm.attributes import flag_modified

from app.config import Settings
from app.core.config_key import config_fernet
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.database import build_engine
from app.models import AppSetting, SystemConfig
from app.models.bounty import BountyAccount
from app.models.integration import Integration
from app.models.session_profile import SessionProfile
from app.models.tracker import Tracker
from app.models.webhook import Webhook


COLUMNS: List[Tuple[Any, str, Callable[[Any], bool]]] = [
    (SystemConfig, 'value', lambda row: bool(row.is_encrypted)),
    (BountyAccount, 'secret', lambda row: True),
    (SessionProfile, 'secrets', lambda row: True),
    (Integration, 'secrets', lambda row: True),
    (Tracker, 'token', lambda row: True),
    (Webhook, 'secret', lambda row: True),
    (Webhook, 'smtp_password', lambda row: True),
    (Webhook, 'auth_token', lambda row: True),
]


def rotated(cipher: MultiFernet, value: str) -> str:
    """
    A token re-encrypted with the current key.

    Raises:
        InvalidToken: No given key decrypts it.
    """

    return cipher.rotate(value.encode('ascii')).decode('ascii')


async def rotate(settings: Settings, check: bool) -> int:
    secret = settings.PHANTOM_CONFIG_KEY
    cipher = config_fernet(secret.get_secret_value() if secret else None, settings.CONFIG_KEY_FILE)
    engine = build_engine(settings.DATABASE_URL)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    counts: Dict[str, int] = {}
    failures: List[str] = []

    try:
        async with factory() as session:
            for model, column, applies in COLUMNS:
                label = f'{model.__tablename__}.{column}'

                for row in (await session.execute(select(model))).scalars():
                    value = getattr(row, column)

                    if not value or not applies(row):
                        continue

                    try:
                        setattr(row, column, rotated(cipher, value))
                        counts[label] = counts.get(label, 0) + 1

                    except InvalidToken:
                        failures.append(f'{label} of row {row.id}')

            for key, path in (('providers.state', ('*', 'key')), ('proxy.upstream', ('password',))):
                row = (await session.execute(select(AppSetting).where(AppSetting.key == key))).scalar_one_or_none()

                if row is None or not isinstance(row.value, dict):
                    continue

                value = dict(row.value)
                entries = value.items() if path[0] == '*' else [(None, value)]

                for name, entry in entries:
                    field = path[-1]

                    if isinstance(entry, dict) and entry.get(field):
                        try:
                            entry[field] = rotated(cipher, entry[field])
                            counts[f'setting {key}'] = counts.get(f'setting {key}', 0) + 1

                        except InvalidToken:
                            failures.append(f'setting {key} {name or field}')

                row.value = value
                flag_modified(row, 'value')

            for label, count in sorted(counts.items()):
                print(f'{label}: {count}')

            if failures:
                print('Not decryptable with the keys given (nothing was written):', file=sys.stderr)

                for item in failures:
                    print(f'  {item}', file=sys.stderr)

                await session.rollback()

                return 1

            if check:
                await session.rollback()
                print('Check only; nothing was written.')

                return 0

            await session.commit()
            print(f'Re-encrypted {sum(counts.values())} values with the current key.')

            return 0

    finally:
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description='Re-encrypt stored secrets with the current configuration key.')
    parser.add_argument('--check', action='store_true', help='report what would be rotated and write nothing')
    arguments = parser.parse_args()

    return asyncio.run(rotate(Settings(), arguments.check))


if __name__ == '__main__':
    sys.exit(main())
