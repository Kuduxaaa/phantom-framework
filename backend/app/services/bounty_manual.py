"""
Private engagements (`docs/guides/programs.md`).

A client engagement or a program without a researcher API is kept by
hand: its rules, the link to its source, a scope file and the record of
who authorized the testing and for how long. It lives under one local
account (provider `manual`) and behaves like any program: its scope is a
snapshot with differences, a narrowing edit applies to its workspace at once
while a widening one waits for Adopt, its policy keeps its versions, and
a workspace made from it takes the authorization dates as its engagement
window. Only the user creates or edits one.
"""

import re

from typing import List

from sqlalchemy import select

from app.core.bounty.diff import scope_diff
from app.core.bounty.scope_file import parse_scope
from app.core.bounty.types import ProviderScope
from app.core.clock import utc_now
from app.core.exceptions import ConflictError
from app.models import BountyAccount, BountyProgram, BountyScopeSnapshot
from app.schemas.bounty import ProgramDetail
from app.schemas.bounty_manual import ManualEngagement, ManualEngagementUpdate
from app.services.bounty_access import user_only
from app.services.bounty_research import record_policy, record_scope
from app.services.bounty_service import EVENT, BountyService, checksum


LOCAL_LABEL = 'Private engagements'


def slug(name: str) -> str:
    return re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')[:100] or 'engagement'


class ManualEngagementService(BountyService):
    """
    Create and edit private engagements.
    """

    async def local_account(self) -> BountyAccount:
        """
        The local account private engagements live under, made once.
        """

        account = (await self.session.execute(select(BountyAccount).where(BountyAccount.provider == 'manual').order_by(BountyAccount.id).limit(1))).scalar_one_or_none()

        if account is None:
            account = BountyAccount(provider='manual', label=LOCAL_LABEL, username='local', secret=self.fernet().encrypt(b'').decode(), status='connected', checked_at=utc_now())
            self.session.add(account)
            await self.session.flush()

        return account

    async def free_handle(self, account: BountyAccount, name: str) -> str:
        base = slug(name)
        taken = set((await self.session.execute(select(BountyProgram.handle).where(BountyProgram.account_id == account.id))).scalars().all())
        handle, index = base, 2

        while handle in taken:
            handle, index = f'{base}-{index}', index + 1

        return handle

    async def store_scope(self, program: BountyProgram, items: List[ProviderScope]) -> None:
        """
        Keep a new snapshot when the items changed; a narrowing change
        applies to the linked workspace, a widening one waits for Adopt.
        """

        records = [item.to_json() for item in items]
        previous = await self.latest(program.id)

        program.scope_count = len(records)
        program.scope_fetched_at = utc_now()

        if previous is not None and previous.checksum == checksum(records):
            record_scope(program, records, changed=False)

            return

        record_scope(program, records, changed=previous is not None)

        diff = scope_diff(previous.items, records) if previous is not None else None
        snapshot = BountyScopeSnapshot(program_id=program.id, items=records, checksum=checksum(records), diff=diff, widened=bool(diff and diff['widened']), fetched_at=utc_now())
        self.session.add(snapshot)
        await self.session.flush()

        if program.in_use and previous is not None and not snapshot.widened:
            await self.apply_to_workspace(program, snapshot)

        if diff:
            await self.commit()
            await self.notice_scope(program, snapshot, diff)

    async def create(self, payload: ManualEngagement) -> ProgramDetail:
        """
        Record a private engagement with its scope and authorization.

        Raises:
            InvalidValueError: The scope file could not be read.
        """

        user_only('Recording a private engagement')

        items = parse_scope(payload.scope)
        account = await self.local_account()
        handle = await self.free_handle(account, payload.name)
        program = BountyProgram(
            account_id  = account.id,
            provider    = 'manual',
            provider_id = handle,
            handle      = handle,
            name        = payload.name,
            url         = payload.url or f'https://phantom.local/engagements/{handle}',
            visibility  = 'private',
            submissions = 'open',
            policy      = payload.policy or None,
            raw         = {'authorization': payload.authorization.model_dump(mode='json'), 'source': payload.url},
            listed      = True,
            fetched_at  = utc_now(),
        )
        self.session.add(program)
        await self.session.flush()

        await record_policy(self.session, program, payload.policy)
        await self.store_scope(program, items)
        await self.commit()
        await self.announce(EVENT, {'action': 'engagement_created', 'program_id': program.id})

        return await self.program_read(program, detail=True)

    async def update(self, program_id: int, payload: ManualEngagementUpdate) -> ProgramDetail:
        """
        Edit a private engagement.

        Raises:
            ConflictError: The program comes from a platform.
            InvalidValueError: The scope file could not be read.
        """

        user_only('Editing a private engagement')

        program = await self.program(program_id)

        if program.provider != 'manual':
            raise ConflictError('Only private engagements are edited by hand; refresh a platform program instead', details={'program_id': program.id})

        fields = payload.model_fields_set

        if 'name' in fields and payload.name:
            program.name = payload.name

        if 'url' in fields:
            program.url = payload.url or f'https://phantom.local/engagements/{program.handle}'
            program.raw = {**(program.raw or {}), 'source': payload.url}

        if 'authorization' in fields and payload.authorization is not None:
            program.raw = {**(program.raw or {}), 'authorization': payload.authorization.model_dump(mode='json')}

        if 'policy' in fields:
            program.policy = payload.policy or None
            await record_policy(self.session, program, payload.policy)

        if payload.scope is not None:
            await self.store_scope(program, parse_scope(payload.scope))

        program.fetched_at = utc_now()

        await self.commit()
        await self.announce(EVENT, {'action': 'engagement_updated', 'program_id': program.id})

        return await self.program_read(program, detail=True)
