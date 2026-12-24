"""
Bug bounty accounts, programs and scopes (`docs/guides/programs.md`).

Every operation is the user's: agents neither connect accounts nor read
tokens, nor turn a program into a vault. Tokens are encrypted with the
configuration key and never returned.

- Connecting an account checks the credentials first; a refused token
  is not kept.
- Syncing is read-only: the programs the account can see are added or
  updated; one no longer listed is kept with `listed = false`.
- Refreshing a scope stores a new snapshot only when the items changed,
  with the difference from the one before. A vault linked to the program
  takes a narrowing change at once (removed items, items no longer
  accepted); a widening one waits until the user adopts it.
- A vault is created from a program, or an existing one takes the
  program's scope, only with an explicit confirmation and from its
  latest snapshot. A vault follows one program at a time.
"""

import hashlib
import json

from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx

from cryptography.fernet import InvalidToken, MultiFernet
from sqlalchemy import delete, func, select
from sqlalchemy.orm import defer

from app.config import Settings
from app.core.bounty.diff import scope_diff
from app.core.bounty.bugcrowd import BugcrowdProvider
from app.core.bounty.hackerone import HackerOneProvider
from app.core.bounty.manual import ManualProvider
from app.core.bounty.scope_map import entries_of
from app.core.bounty.types import FACTS, REFUSALS, BountyProvider, ProviderError, ProviderScope
from app.core.config_key import config_fernet
from app.core.engagement import rules_from
from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError
from app.core.scope_entries import NETWORK_KINDS, entry_from, parse_url
from app.models import BountyAccount, BountyProgram, BountyScopeSnapshot, PlatformType, ScopeEntryRecord, Vault
from app.repositories.scope_entry import values_of
from app.schemas.bounty import AccountCreate, AccountRead, AccountUpdate, InboxItem, ProgramDetail, ProgramPage, ProgramRead, ProgramUpdate, ProgramWorkspace, SnapshotRead, SyncResult, VaultFromProgram
from app.schemas.vault import VaultCreate, VaultUpdate
from app.services.notifications import notify
from app.services.pictures import has_picture_column, program_picture
from app.services.base import BaseService
from app.services.bounty_access import user_only
from app.services.bounty_authorization import suspend_testing
from app.services.bounty_runs import RunRecorder
from app.services.bounty_research import record_policy, record_scope
from app.services.scope_service import MAX_ENTRIES, ScopeService
from app.services.vault_service import VaultService


EVENT = 'bounty.updated'

PROVIDERS = {'hackerone': HackerOneProvider, 'bugcrowd': BugcrowdProvider, 'manual': ManualProvider}

PLATFORMS = {'hackerone': PlatformType.HACKERONE, 'bugcrowd': PlatformType.BUGCROWD}


def parse_day(value: Any) -> Optional[date]:
    return date.fromisoformat(value) if isinstance(value, str) and value else None


def now() -> datetime:
    return datetime.now(timezone.utc)


def checksum(items: List[Dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(items, sort_keys=True, ensure_ascii=False).encode('utf-8')).hexdigest()


MISSING = object()

READ_COLUMNS = (
    'id', 'account_id', 'provider', 'provider_id', 'handle', 'name', 'url', 'visibility', 'submissions', 'offers_bounties',
    'currency', 'listed', 'watched', 'vault_id', 'fetched_at', 'scope_fetched_at', 'started_at', *FACTS,
)

SORTS = {
    'name':    lambda: func.lower(BountyProgram.name),
    'started': lambda: BountyProgram.started_at,
    'reports': lambda: BountyProgram.my_reports,
    'earned':  lambda: BountyProgram.my_earned,
    'scope':   lambda: BountyProgram.scope_count,
    'synced':  lambda: BountyProgram.fetched_at,
}

FLAGS = ('triage_active', 'fast_payments', 'safe_harbor', 'open_scope')


def moment(value: Any) -> Optional[datetime]:
    """
    A provider timestamp as an aware datetime, or None.
    """

    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00')) if value else None
    except ValueError:
        return None

    return parsed.replace(tzinfo=timezone.utc) if parsed is not None and parsed.tzinfo is None else parsed


class BountyService(BaseService):
    """
    Accounts, program directory, scope snapshots and vaults from
    programs.

    Args:
        transport: Replaces the network for every provider call (tests).
    """

    def __init__(self, session, bus, settings: Settings, transport: Optional[httpx.AsyncBaseTransport] = None):
        super().__init__(session, bus)

        self.settings = settings
        self.transport = transport
        self.trigger = 'user'

    def fernet(self) -> MultiFernet:
        secret = self.settings.PHANTOM_CONFIG_KEY

        return config_fernet(secret.get_secret_value() if secret else None, self.settings.CONFIG_KEY_FILE)

    def token(self, account: BountyAccount) -> str:
        try:
            return self.fernet().decrypt(account.secret.encode()).decode()
        except (InvalidToken, ValueError) as error:
            raise InvalidValueError('This account was saved with another configuration key; enter its token again', details={'account_id': account.id}) from error

    def provider(self, name: str, username: str, token: str) -> BountyProvider:
        return PROVIDERS[name](username, token, transport=self.transport)

    async def account(self, account_id: int) -> BountyAccount:
        row = await self.session.get(BountyAccount, account_id)

        if row is None:
            raise NotFoundError('Bounty account', account_id)

        return row

    async def read(self, row: BountyAccount) -> AccountRead:
        count = (await self.session.execute(select(func.count()).select_from(BountyProgram).where(BountyProgram.account_id == row.id, BountyProgram.listed.is_(True)))).scalar_one()

        return AccountRead(
            id             = row.id,
            provider       = row.provider,
            label          = row.label,
            username       = row.username,
            status         = row.status,
            status_message = row.status_message,
            capabilities   = list(PROVIDERS[row.provider].capabilities),
            checked_at     = row.checked_at,
            synced_at      = row.synced_at,
            created_at     = row.created_at,
            program_count  = count,
        )

    async def accounts(self) -> List[AccountRead]:
        user_only('Reading bounty accounts')

        rows = (await self.session.execute(select(BountyAccount).order_by(BountyAccount.id))).scalars().all()

        return [await self.read(row) for row in rows]

    async def call(self, account: BountyAccount, action: Callable[[BountyProvider], Any]) -> Any:
        """
        Run one provider action with the account's token, recording a
        refusal on the account.
        """

        provider = self.provider(account.provider, account.username, self.token(account))

        try:
            result = await action(provider)
        except ProviderError as error:
            if error.code in REFUSALS:
                account.status, account.status_message, account.checked_at = error.code, str(error)[:300], now()
                await self.commit()
                await self.withdraw_account(account)

            raise InvalidValueError(str(error), details={'code': error.code, 'provider': account.provider}) from error
        finally:
            await provider.close()

        return result

    async def connect(self, payload: AccountCreate) -> AccountRead:
        """
        Check and keep an account; refused credentials are not kept.

        Raises:
            InvalidValueError: The provider refused or could not be reached.
        """

        user_only('Connecting a bounty account')

        provider = self.provider(payload.provider, payload.username, payload.token)

        try:
            identity = await provider.identity()
        except ProviderError as error:
            raise InvalidValueError(str(error), details={'code': error.code, 'provider': payload.provider}) from error
        finally:
            await provider.close()

        row = BountyAccount(
            provider   = payload.provider,
            label      = payload.label,
            username   = identity.username,
            secret     = self.fernet().encrypt(payload.token.encode()).decode(),
            status     = 'connected',
            checked_at = now(),
        )
        self.session.add(row)
        await self.commit()
        await self.announce(EVENT, {'action': 'account_created', 'account_id': row.id})

        return await self.read(row)

    async def update_account(self, account_id: int, payload: AccountUpdate) -> AccountRead:
        user_only('Changing a bounty account')

        row = await self.account(account_id)

        if payload.label is not None:
            row.label = payload.label

        if payload.token is not None:
            provider = self.provider(row.provider, row.username, payload.token)

            try:
                await provider.identity()
            except ProviderError as error:
                raise InvalidValueError(str(error), details={'code': error.code, 'provider': row.provider}) from error
            finally:
                await provider.close()

            row.secret = self.fernet().encrypt(payload.token.encode()).decode()
            row.status, row.status_message, row.checked_at = 'connected', None, now()

        await self.commit()

        return await self.read(row)

    async def check(self, account_id: int) -> AccountRead:
        """
        Check the stored credentials again.
        """

        user_only('Checking a bounty account')

        row = await self.account(account_id)

        try:
            await self.call(row, lambda provider: provider.identity())
            row.status, row.status_message = 'connected', None
        except InvalidValueError as error:
            row.status = error.details.get('code', 'unavailable') if error.details.get('code') in ('auth_failed', 'forbidden') else 'unavailable'
            row.status_message = str(error)[:300]

        row.checked_at = now()
        await self.commit()

        return await self.read(row)

    async def disconnect(self, account_id: int) -> None:
        """
        Forget an account, its token and its programs and snapshots;
        vaults created from them stay.
        """

        user_only('Removing a bounty account')

        row = await self.account(account_id)
        await self.session.delete(row)
        await self.commit()
        await self.announce(EVENT, {'action': 'account_deleted', 'account_id': account_id})

    async def offered(self, account: BountyAccount, capability: str, action: Callable[[BountyProvider], Any]) -> Any:
        """
        Run a read the provider offers only on some platforms.

        Raises:
            ConflictError: The account's platform does not offer it.
        """

        if capability not in PROVIDERS[account.provider].capabilities:
            raise ConflictError(f'{account.provider} does not offer this through its researcher API', details={'capability': capability})

        return await self.call(account, action)

    async def hacktivity(self, program_id: int) -> List[Dict[str, Any]]:
        """
        The program's disclosed reports (read on demand, not stored).
        """

        user_only('Reading Hacktivity')

        program = await self.program(program_id)
        account = await self.account(program.account_id)

        return await self.offered(account, 'hacktivity', lambda provider: provider.hacktivity(program.handle))

    async def earnings(self, account_id: int) -> Dict[str, Any]:
        """
        The account's balance, earnings and payouts as the platform
        recorded them (read on demand, not stored).
        """

        user_only('Reading earnings')

        account = await self.account(account_id)

        return await self.offered(account, 'earnings', lambda provider: provider.earnings())

    async def withdraw_account(self, account: BountyAccount) -> None:
        """
        The platform refused the account: its programs can no longer be
        confirmed, so testing stops in their vaults.
        """

        rows = (await self.session.execute(select(BountyProgram).where(BountyProgram.account_id == account.id, BountyProgram.vault_id.is_not(None)))).scalars().all()
        reason = f'The {account.provider} account {account.label} was refused, so the program can no longer be confirmed.'

        await suspend_testing(self, [(row, reason) for row in rows])

    async def sync(self, account_id: int) -> SyncResult:
        """
        Read the programs the account can see (read-only).
        """

        user_only('Syncing bounty programs')

        account = await self.account(account_id)
        run = RunRecorder(self, account, 'programs')
        read: Dict[str, Any] = {}

        async def fetch(provider: BountyProvider) -> List[Any]:
            found = await provider.all_programs()
            read['partial'] = getattr(provider, 'partial', None)
            read['drift'] = sorted(getattr(provider, 'drift', ()))

            return found

        try:
            programs = await self.call(account, fetch)

        except InvalidValueError as error:
            await run.failed(error)
            raise

        partial = read.get('partial')
        existing = {row.handle: row for row in (await self.session.execute(select(BountyProgram).where(BountyProgram.account_id == account.id))).scalars().all()}
        added = updated = 0
        seen = set()
        withdrawn: List[Tuple[BountyProgram, str]] = []

        for program in programs:
            seen.add(program.handle)
            values = {
                'provider_id': program.provider_id, 'name': program.name[:200], 'url': program.url[:500], 'visibility': program.visibility,
                'submissions': program.submissions, 'offers_bounties': program.offers_bounties, 'currency': program.currency,
                'raw': program.raw, 'listed': True, 'fetched_at': now(), 'started_at': moment(program.started_at),
                **{name: program.facts.get(name) for name in FACTS},
            }

            if program.policy is not None:
                values['policy'] = program.policy

            row = existing.get(program.handle)

            if row is None:
                self.session.add(BountyProgram(account_id=account.id, provider=account.provider, handle=program.handle, **values))
                added += 1
            else:
                if row.submissions != 'closed' and program.submissions == 'closed':
                    withdrawn.append((row, f'{account.provider} lists {row.name} as closed to submissions.'))

                for key, value in values.items():
                    setattr(row, key, value)

                updated += 1

        unlisted = 0

        for handle, row in existing.items():
            if partial is None and handle not in seen and row.listed:
                row.listed = False
                unlisted += 1
                withdrawn.append((row, f'{row.name} is no longer listed for the {account.provider} account {account.label}.'))

        account.synced_at = now()
        account.status, account.status_message = 'connected', None
        await self.commit()
        await self.announce(EVENT, {'action': 'synced', 'account_id': account.id})
        await run.done({'added': added, 'updated': updated, 'unlisted': unlisted}, partial, read.get('drift', ()))
        await suspend_testing(self, withdrawn)

        return SyncResult(account=await self.read(account), added=added, updated=updated, unlisted=unlisted)

    async def program(self, program_id: int) -> BountyProgram:
        row = await self.session.get(BountyProgram, program_id)

        if row is None:
            raise NotFoundError('Program', program_id)

        return row

    async def latest(self, program_id: int) -> Optional[BountyScopeSnapshot]:
        return (await self.session.execute(select(BountyScopeSnapshot).where(BountyScopeSnapshot.program_id == program_id).order_by(BountyScopeSnapshot.id.desc()).limit(1))).scalar_one_or_none()

    async def program_read(self, row: BountyProgram, detail: bool = False, snapshot: Any = MISSING, picture: Optional[bool] = None) -> ProgramRead:
        """
        A program for the interface; `snapshot` is its latest snapshot
        when the caller already loaded it (None for none), `picture`
        whether it has a picture when the caller left its raw fields
        unloaded.
        """

        if snapshot is MISSING:
            snapshot = await self.latest(row.id) if row.vault_id is not None else None

        values = {column: getattr(row, column) for column in READ_COLUMNS}
        values['scope_items'] = row.scope_count or 0
        values['asset_types'] = [kind for kind in (row.asset_types or '').split(',') if kind]
        values['scope_changed_at'] = row.scope_changed_at
        values['has_picture'] = picture if picture is not None else program_picture(row) is not None
        values['pending_review'] = bool(snapshot is not None and row.vault_id is not None and snapshot.widened and snapshot.adopted_at is None)

        if detail:
            return ProgramDetail(**values, policy=row.policy, raw=row.raw or {}, notes=row.notes, weaknesses=row.weaknesses or [], exclusions=row.exclusions or [])

        return ProgramRead(**values)

    async def directory(
        self,
        search:      Optional[str] = None,
        submissions: Optional[str] = None,
        bounties:    Optional[bool] = None,
        watched:     Optional[bool] = None,
        account_id:  Optional[int] = None,
        visibility:  Optional[str] = None,
        listed:      Optional[bool] = None,
        vault:       Optional[bool] = None,
        reported:    Optional[bool] = None,
        flags:       Tuple[str, ...] = (),
        sort:        str = 'name',
        descending:  bool = False,
        limit:       int = 50,
        offset:      int = 0,
        asset_type:  Optional[str] = None,
        changed_days: Optional[int] = None,
        review:      Optional[bool] = None,
    ) -> ProgramPage:
        """
        One page of the directory with its filters and sort, and how many
        match. Only the columns the list shows are read, and pending scope
        reviews are looked up for the page in one query.
        """

        user_only('Reading the program directory')

        conditions = []

        if search:
            pattern = f'%{search.strip().lower()}%'
            conditions.append(func.lower(BountyProgram.name).like(pattern) | func.lower(BountyProgram.handle).like(pattern))

        if submissions:
            conditions.append(BountyProgram.submissions == submissions)

        if bounties is not None:
            conditions.append(BountyProgram.offers_bounties.is_(bounties))

        if watched is not None:
            conditions.append(BountyProgram.watched.is_(watched))

        if account_id is not None:
            conditions.append(BountyProgram.account_id == account_id)

        if visibility:
            conditions.append(BountyProgram.visibility == visibility)

        if listed is not None:
            conditions.append(BountyProgram.listed.is_(listed))

        if vault is not None:
            conditions.append(BountyProgram.vault_id.is_not(None) if vault else BountyProgram.vault_id.is_(None))

        if reported is not None:
            conditions.append(BountyProgram.my_reports > 0 if reported else func.coalesce(BountyProgram.my_reports, 0) == 0)

        for name in flags:
            if name in FLAGS:
                conditions.append(getattr(BountyProgram, name).is_(True))

        if asset_type:
            conditions.append(BountyProgram.asset_types.like(f'%,{asset_type.upper()},%'))

        if changed_days:
            conditions.append(BountyProgram.scope_changed_at >= now() - timedelta(days=changed_days))

        if review is not None:
            awaiting = (
                select(BountyScopeSnapshot.id)
                .where(
                    BountyScopeSnapshot.program_id == BountyProgram.id,
                    BountyScopeSnapshot.widened.is_(True),
                    BountyScopeSnapshot.adopted_at.is_(None),
                    BountyScopeSnapshot.id == select(func.max(BountyScopeSnapshot.id)).where(BountyScopeSnapshot.program_id == BountyProgram.id).correlate(BountyProgram).scalar_subquery(),
                )
                .correlate(BountyProgram)
                .exists()
            )
            conditions.append(awaiting & BountyProgram.vault_id.is_not(None) if review else ~awaiting | BountyProgram.vault_id.is_(None))

        total = (await self.session.execute(select(func.count()).select_from(BountyProgram).where(*conditions))).scalar_one()
        column = SORTS.get(sort, SORTS['name'])()
        ordering = [column.is_(None), column.desc() if descending else column.asc(), BountyProgram.id]
        found = (await self.session.execute(
            select(BountyProgram, has_picture_column()).options(defer(BountyProgram.raw), defer(BountyProgram.policy)).where(*conditions).order_by(*ordering).limit(limit).offset(offset)
        )).all()
        rows = [row for row, _picture in found]
        pictures = {row.id: bool(picture) for row, picture in found}

        linked = [row.id for row in rows if row.vault_id is not None]
        latest: Dict[int, BountyScopeSnapshot] = {}

        if linked:
            newest = select(func.max(BountyScopeSnapshot.id)).where(BountyScopeSnapshot.program_id.in_(linked)).group_by(BountyScopeSnapshot.program_id)
            latest = {snapshot.program_id: snapshot for snapshot in (await self.session.execute(select(BountyScopeSnapshot).where(BountyScopeSnapshot.id.in_(newest)))).scalars().all()}

        return ProgramPage(items=[await self.program_read(row, snapshot=latest.get(row.id), picture=pictures[row.id]) for row in rows], total=total)

    async def programs(self, search: Optional[str] = None, submissions: Optional[str] = None, bounties: Optional[bool] = None, watched: Optional[bool] = None, account_id: Optional[int] = None) -> List[ProgramRead]:
        """
        The program directory, listed ones first, then by name.
        """

        user_only('Reading the program directory')

        query = select(BountyProgram)

        if search:
            pattern = f'%{search.strip().lower()}%'
            query = query.where(func.lower(BountyProgram.name).like(pattern) | func.lower(BountyProgram.handle).like(pattern))

        if submissions:
            query = query.where(BountyProgram.submissions == submissions)

        if bounties is not None:
            query = query.where(BountyProgram.offers_bounties.is_(bounties))

        if watched is not None:
            query = query.where(BountyProgram.watched.is_(watched))

        if account_id is not None:
            query = query.where(BountyProgram.account_id == account_id)

        rows = (await self.session.execute(query.order_by(BountyProgram.listed.desc(), func.lower(BountyProgram.name)))).scalars().all()

        return [await self.program_read(row) for row in rows]

    async def program_detail(self, program_id: int) -> ProgramDetail:
        user_only('Reading a program')

        return await self.program_read(await self.program(program_id), detail=True)

    async def update_program(self, program_id: int, payload: ProgramUpdate) -> ProgramRead:
        user_only('Changing a program')

        row = await self.program(program_id)

        if payload.watched is not None:
            row.watched = payload.watched

        if payload.notes is not None:
            row.notes = payload.notes or None

        await self.commit()

        return await self.program_read(row)

    async def snapshots(self, program_id: int) -> List[SnapshotRead]:
        user_only('Reading scope snapshots')

        await self.program(program_id)
        rows = (await self.session.execute(select(BountyScopeSnapshot).where(BountyScopeSnapshot.program_id == program_id).order_by(BountyScopeSnapshot.id.desc()))).scalars().all()

        return [SnapshotRead.model_validate(row) for row in rows]

    async def refresh_scope(self, program_id: int) -> SnapshotRead:
        """
        Fetch the program's details and structured scope; keep a new
        snapshot when the items changed. A linked vault takes a narrowing
        change at once; a widening one waits for adoption.
        """

        user_only('Refreshing a program scope')

        program = await self.program(program_id)
        account = await self.account(program.account_id)

        run = RunRecorder(self, account, 'scope', program.id)
        drift: List[str] = []

        extras: Dict[str, Any] = {}

        async def fetch(provider: BountyProvider) -> Tuple[Any, List[ProviderScope]]:
            found = await provider.program(program.handle), await provider.scopes(program.handle)
            drift.extend(getattr(provider, 'drift', ()))

            for name in ('weaknesses', 'exclusions'):
                if hasattr(provider, name):
                    try:
                        extras[name] = await getattr(provider, name)(program.handle)
                    except ProviderError as error:
                        if error.code in REFUSALS:
                            raise

            return found

        try:
            details, items = await self.call(account, fetch)

        except InvalidValueError as error:
            await run.failed(error)
            raise

        closing = program.submissions != 'closed' and details.submissions == 'closed'

        if 'weaknesses' in extras:
            program.weaknesses = extras['weaknesses']

        if 'exclusions' in extras:
            program.exclusions = extras['exclusions']

        program.policy = details.policy
        program.submissions, program.visibility = details.submissions, details.visibility
        program.scope_fetched_at = now()

        await record_policy(self.session, program, details.policy)

        records = [item.to_json() for item in items]
        previous = await self.latest(program.id)

        program.scope_count = len(records)

        if previous is not None and previous.checksum == checksum(records):
            await run.done({'items': len(records)}, drift=drift)
            record_scope(program, records, changed=False)
            await self.commit()

            if closing:
                await suspend_testing(self, [(program, f'{program.provider} lists {program.name} as closed to submissions.')])

            return SnapshotRead.model_validate(previous)

        await run.done({'items': len(records)}, drift=drift)
        record_scope(program, records, changed=previous is not None)

        diff = scope_diff(previous.items, records) if previous is not None else None
        snapshot = BountyScopeSnapshot(program_id=program.id, items=records, checksum=checksum(records), diff=diff, widened=bool(diff and diff['widened']), fetched_at=now())
        self.session.add(snapshot)
        await self.session.flush()

        if program.vault_id is not None and previous is not None and not snapshot.widened:
            await self.apply_to_vault(program, snapshot)

        await self.commit()
        await self.announce(EVENT, {'action': 'scope_refreshed', 'program_id': program.id, 'widened': snapshot.widened})

        if closing:
            await suspend_testing(self, [(program, f'{program.provider} lists {program.name} as closed to submissions.')])

        if diff:
            await self.notice_scope(program, snapshot, diff)

        return SnapshotRead.model_validate(snapshot)

    async def notice_scope(self, program: BountyProgram, snapshot: BountyScopeSnapshot, diff: Dict[str, Any]) -> None:
        """
        Tell the user a watched program's scope changed: widened scope
        waits for adoption, narrowed or changed scope was applied.
        """

        counts = f"{len(diff.get('added') or [])} added, {len(diff.get('removed') or [])} removed, {len(diff.get('changed') or [])} changed"

        if snapshot.widened:
            await notify(self.session, self.bus, program.vault_id, 'scope_widened', f'{program.name}: scope widened', f'{counts}. Review and adopt it before testing the new assets.', f'/programs?program={program.id}', f'scope:{program.id}')
        else:
            await notify(self.session, self.bus, program.vault_id, 'scope_narrowed', f'{program.name}: scope changed', f'{counts}.' + (' Applied to your scope.' if program.vault_id is not None else ''), f'/programs?program={program.id}', f'scope:{program.id}')

    async def apply_to_vault(self, program: BountyProgram, snapshot: BountyScopeSnapshot) -> None:
        """
        Replace the vault's entries imported from this provider with the
        snapshot's, keeping entries from anywhere else.
        """

        vault = await self.session.get(Vault, program.vault_id)

        if vault is None:
            return

        source = f'import:{program.provider}'
        items = [ProviderScope(**{key: value for key, value in item.items() if key in ProviderScope.__dataclass_fields__}) for item in snapshot.items]
        entries = [entry_from(values) for values in entries_of(items, program.provider)]
        kept = (await self.session.execute(select(ScopeEntryRecord).where(ScopeEntryRecord.vault_id == vault.id, ScopeEntryRecord.source != source))).scalars().all()

        if len(kept) + len(entries) > MAX_ENTRIES:
            raise InvalidValueError(f'A workspace holds at most {MAX_ENTRIES} scope entries', details={'limit': MAX_ENTRIES})

        await self.session.execute(delete(ScopeEntryRecord).where(ScopeEntryRecord.vault_id == vault.id, ScopeEntryRecord.source == source))
        fresh = [ScopeEntryRecord(vault_id=vault.id, actor='user', **values_of(entry)) for entry in entries]
        self.session.add_all(fresh)
        await self.session.flush()
        await ScopeService(self.session, self.bus).apply(vault, [*kept, *fresh])

        snapshot.adopted_at = now()

    async def inbox(self) -> List[InboxItem]:
        """
        Scope changes (snapshots with a difference) not marked seen,
        newest first.
        """

        user_only('Reading the scope inbox')

        rows = (await self.session.execute(
            select(BountyScopeSnapshot, BountyProgram)
            .join(BountyProgram, BountyProgram.id == BountyScopeSnapshot.program_id)
            .where(BountyScopeSnapshot.seen_at.is_(None))
            .order_by(BountyScopeSnapshot.id.desc())
            .limit(200)
        )).all()
        items = []

        for snapshot, program in rows:
            if not snapshot.diff:
                continue

            latest = await self.latest(program.id)
            pending = program.vault_id is not None and snapshot.widened and snapshot.adopted_at is None and latest is not None and latest.id == snapshot.id

            items.append(InboxItem(program_id=program.id, program_name=program.name, handle=program.handle, vault_id=program.vault_id, pending_review=pending, snapshot=SnapshotRead.model_validate(snapshot)))

        return items

    async def mark_seen(self, snapshot_ids: List[int]) -> int:
        """
        Mark scope changes seen; a widening change still waits for
        adoption.
        """

        user_only('Changing the scope inbox')

        rows = (await self.session.execute(select(BountyScopeSnapshot).where(BountyScopeSnapshot.id.in_(snapshot_ids), BountyScopeSnapshot.seen_at.is_(None)))).scalars().all()

        for row in rows:
            row.seen_at = now()

        await self.commit()
        await self.announce(EVENT, {'action': 'inbox_seen', 'count': len(rows)})

        return len(rows)

    async def adopt(self, program_id: int, snapshot_id: int) -> SnapshotRead:
        """
        Apply a snapshot (widening ones included) to the linked vault,
        after the user reviewed it.

        Raises:
            ConflictError: The program has no linked vault, or the
                snapshot is not its latest.
        """

        user_only('Adopting a scope change')

        program = await self.program(program_id)
        snapshot = await self.latest(program.id)

        if program.vault_id is None:
            raise ConflictError('This program has no workspace; create one from it first', details={'program_id': program.id})

        if snapshot is None or snapshot.id != snapshot_id:
            raise ConflictError('Only the latest snapshot can be adopted; refresh and review it', details={'latest': snapshot.id if snapshot else None})

        await self.apply_to_vault(program, snapshot)
        await self.commit()
        await self.announce(EVENT, {'action': 'scope_adopted', 'program_id': program.id})

        return SnapshotRead.model_validate(snapshot)

    @staticmethod
    def authorize_window(program: BountyProgram, vault: Any) -> None:
        """
        A private engagement's authorization dates become the vault's
        engagement window.
        """

        authorization = (program.raw or {}).get('authorization') if program.provider == 'manual' else None

        if not authorization or not (authorization.get('starts_on') or authorization.get('ends_on')):
            return

        rules = rules_from(vault.engagement)
        vault.engagement = replace(rules, starts_on=parse_day(authorization.get('starts_on')), ends_on=parse_day(authorization.get('ends_on'))).to_json()
        vault.policy_version = (vault.policy_version or 1) + 1

    async def create_vault(self, program_id: int, payload: VaultFromProgram) -> ProgramRead:
        """
        Create a vault from the program's latest snapshot.

        Raises:
            ConflictError: Not confirmed, no snapshot, or already linked.
            InvalidValueError: The scope lists no web destination to name
                the vault's primary domain.
        """

        user_only('Creating a workspace from a program')

        program = await self.program(program_id)
        snapshot = await self.latest(program.id)

        if not payload.confirm:
            raise ConflictError('Confirm that you have read the program rules and may test its scope', details={'confirm': True})

        if snapshot is None:
            raise ConflictError('Refresh the program scope first', details={'program_id': program.id})

        if program.vault_id is not None:
            raise ConflictError('This program already has a workspace', details={'vault_id': program.vault_id})

        items = [ProviderScope(**{key: value for key, value in item.items() if key in ProviderScope.__dataclass_fields__}) for item in snapshot.items]
        entries = [entry_from(values) for values in entries_of(items, program.provider)]
        domain = primary_domain(entries)

        if domain is None:
            raise InvalidValueError('The scope lists no web destination; create the workspace by hand', details={'program_id': program.id})

        vault = await VaultService(self.session, self.bus).create(VaultCreate(
            name          = payload.name or program.name[:200],
            platform      = PLATFORMS.get(program.provider, PlatformType.CUSTOM),
            target_domain = domain,
            program_url   = program.url,
            scope_enabled = True,
        ))
        program.vault_id = vault.id
        await self.session.flush()
        await self.apply_to_vault(program, snapshot)
        self.authorize_window(program, await self.session.get(Vault, vault.id))
        await self.commit()
        await self.announce(EVENT, {'action': 'vault_created', 'program_id': program.id, 'vault_id': vault.id})

        return await self.program_read(program)

    async def use(self, program_id: int, payload: ProgramWorkspace) -> ProgramRead:
        """
        Put the program's latest scope to work in an existing vault and
        turn the vault's scope on. Entries the user added stay; those of
        the program the vault followed before are taken out, and a vault
        this program was used in before is left.

        Raises:
            ConflictError: Not confirmed, or no snapshot.
            InvalidValueError: Nothing in the scope can be tested over
                the network, so turning it on would refuse everything.
        """

        user_only('Using the scope of a program')

        program = await self.program(program_id)
        vault = await VaultService(self.session, self.bus).get(payload.vault_id)
        snapshot = await self.latest(program.id)

        if not payload.confirm:
            raise ConflictError('Confirm that you have read the program rules and may test its scope', details={'confirm': True})

        if snapshot is None:
            raise ConflictError('Refresh the program scope first', details={'program_id': program.id})

        items = [ProviderScope(**{key: value for key, value in item.items() if key in ProviderScope.__dataclass_fields__}) for item in snapshot.items]
        entries = [entry_from(values) for values in entries_of(items, program.provider)]

        if not any(entry.effect == 'include' and entry.kind in (*NETWORK_KINDS, 'url') for entry in entries):
            raise InvalidValueError('The scope lists nothing that can be tested over the network', details={'program_id': program.id})

        followed = (await self.session.execute(select(BountyProgram).where(BountyProgram.vault_id == vault.id, BountyProgram.id != program.id))).scalars().all()

        for other in followed:
            await self.detach(other)

        if program.vault_id is not None and program.vault_id != vault.id:
            await self.detach(program)

        program.vault_id = vault.id
        await self.session.flush()
        await self.apply_to_vault(program, snapshot)
        self.authorize_window(program, vault)
        await VaultService(self.session, self.bus).update(vault.id, VaultUpdate(scope_enabled=True))
        await self.commit()
        await self.announce(EVENT, {'action': 'scope_used', 'program_id': program.id, 'vault_id': vault.id})

        return await self.program_read(program)

    async def leave(self, program_id: int) -> ProgramRead:
        """
        Stop following the program: the entries it brought leave the
        vault. The scope stays on, so nothing opens up by itself.
        """

        user_only('Leaving the scope of a program')

        program = await self.program(program_id)

        if program.vault_id is not None:
            await self.detach(program)
            await self.commit()
            await self.announce(EVENT, {'action': 'scope_left', 'program_id': program.id})

        return await self.program_read(program)

    async def detach(self, program: BountyProgram) -> None:
        """
        Unlink a program from its vault and take its entries out.
        """

        vault = await self.session.get(Vault, program.vault_id)
        program.vault_id = None

        if vault is None:
            return

        source = f'import:{program.provider}'

        await self.session.execute(delete(ScopeEntryRecord).where(ScopeEntryRecord.vault_id == vault.id, ScopeEntryRecord.source == source))
        kept = (await self.session.execute(select(ScopeEntryRecord).where(ScopeEntryRecord.vault_id == vault.id))).scalars().all()
        await ScopeService(self.session, self.bus).apply(vault, list(kept))


def primary_domain(entries: List[Any]) -> Optional[str]:
    """
    The first included web destination's host, as the vault's primary
    domain.
    """

    for entry in entries:
        if entry.effect != 'include':
            continue

        if entry.kind in NETWORK_KINDS and entry.kind != 'cidr':
            return entry.value.removeprefix('*.')

        if entry.kind == 'url':
            prefix = parse_url(entry.value)

            if prefix is not None:
                return prefix.host

    return None
