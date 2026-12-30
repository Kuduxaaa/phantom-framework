"""
What the researcher keeps around programs (`docs/guides/programs.md`):
the facts of the latest scope the directory filters on, the history of
a program's policy text, private notes, and saved directory views. Only
the user reads or changes any of it.
"""

import hashlib

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

from app.core.exceptions import ConflictError, InvalidValueError, NotFoundError
from app.models import BountyPolicySnapshot, BountyProgram, BountyProgramView
from app.schemas.bounty_research import PolicyVersion, ProgramViewCreate, ProgramViewRead, ProgramViewUpdate
from app.services.base import BaseService
from app.services.guards import user_only


MAX_VIEWS = 50

MAX_POLICY_VERSIONS = 50


def asset_types(records: List[Dict[str, Any]]) -> Optional[str]:
    """
    The asset types of a scope as a searchable list, `,URL,WILDCARD,`.
    """

    kinds = sorted({str(item.get('asset_type') or '').upper() for item in records if item.get('asset_type')})

    return f",{','.join(kinds)}," if kinds else None


def record_scope(program: BountyProgram, records: List[Dict[str, Any]], changed: bool) -> None:
    """
    Keep the facts of a freshly fetched scope on its program: its asset
    types, and when it last changed.
    """

    program.asset_types = asset_types(records)

    if changed:
        program.scope_changed_at = datetime.now(timezone.utc)


async def record_policy(session: Any, program: BountyProgram, text: Optional[str]) -> bool:
    """
    Keep a new version of the program's policy when its text changed;
    at most MAX_POLICY_VERSIONS are kept, the oldest dropped first.

    Returns:
        Whether a new version was stored.
    """

    if not text:
        return False

    digest = hashlib.sha256(text.encode('utf-8')).hexdigest()
    latest = (await session.execute(
        select(BountyPolicySnapshot.checksum).where(BountyPolicySnapshot.program_id == program.id).order_by(BountyPolicySnapshot.id.desc()).limit(1)
    )).scalar_one_or_none()

    if latest == digest:
        return False

    session.add(BountyPolicySnapshot(program_id=program.id, text=text, checksum=digest, fetched_at=datetime.now(timezone.utc)))
    await session.flush()

    ids = (await session.execute(
        select(BountyPolicySnapshot.id).where(BountyPolicySnapshot.program_id == program.id).order_by(BountyPolicySnapshot.id.desc()).offset(MAX_POLICY_VERSIONS)
    )).scalars().all()

    for old in ids:
        await session.delete(await session.get(BountyPolicySnapshot, old))

    return True


class BountyResearchService(BaseService):
    """
    Policy history, notes and saved views of the program directory.
    """

    async def policy_history(self, program_id: int) -> List[PolicyVersion]:
        """
        The program's policy versions, newest first.
        """

        user_only('Reading a program')

        rows = (await self.session.execute(
            select(BountyPolicySnapshot).where(BountyPolicySnapshot.program_id == program_id).order_by(BountyPolicySnapshot.id.desc())
        )).scalars().all()

        if not rows and await self.session.get(BountyProgram, program_id) is None:
            raise NotFoundError('Program', program_id)

        return [PolicyVersion.model_validate(row) for row in rows]

    async def views(self) -> List[ProgramViewRead]:
        """
        Saved directory views, pinned first, then by name.
        """

        user_only('Reading saved program views')

        rows = (await self.session.execute(select(BountyProgramView).order_by(BountyProgramView.pinned.desc(), func.lower(BountyProgramView.name)))).scalars().all()

        return [ProgramViewRead.model_validate(row) for row in rows]

    async def name_taken(self, name: str, exclude: Optional[int] = None) -> bool:
        query = select(BountyProgramView.id).where(func.lower(BountyProgramView.name) == name.lower())

        if exclude is not None:
            query = query.where(BountyProgramView.id != exclude)

        return (await self.session.execute(query)).first() is not None

    async def create_view(self, payload: ProgramViewCreate) -> ProgramViewRead:
        """
        Save the directory's current filters under a name.

        Raises:
            ConflictError: The name is taken.
            InvalidValueError: MAX_VIEWS are saved already.
        """

        user_only('Saving a program view')

        count = (await self.session.execute(select(func.count(BountyProgramView.id)))).scalar_one()

        if count >= MAX_VIEWS:
            raise InvalidValueError(f'At most {MAX_VIEWS} program views can be saved', details={'limit': MAX_VIEWS})

        if await self.name_taken(payload.name):
            raise ConflictError(f'A view named {payload.name} already exists', details={'field': 'name'})

        row = BountyProgramView(name=payload.name, query=payload.query.model_dump(exclude_none=True), pinned=payload.pinned)
        self.session.add(row)
        await self.commit()
        await self.session.refresh(row)
        await self.announce('bounty.views', {'action': 'created', 'id': row.id})

        return ProgramViewRead.model_validate(row)

    async def update_view(self, view_id: int, payload: ProgramViewUpdate) -> ProgramViewRead:
        """
        Rename, re-pin or replace the filters of a saved view.
        """

        user_only('Changing a program view')

        row = await self.session.get(BountyProgramView, view_id)

        if row is None:
            raise NotFoundError('Program view', view_id)

        if payload.name is not None and payload.name != row.name:
            if await self.name_taken(payload.name, exclude=row.id):
                raise ConflictError(f'A view named {payload.name} already exists', details={'field': 'name'})

            row.name = payload.name

        if payload.pinned is not None:
            row.pinned = payload.pinned

        if payload.query is not None:
            row.query = payload.query.model_dump(exclude_none=True)

        await self.commit()
        await self.session.refresh(row)
        await self.announce('bounty.views', {'action': 'updated', 'id': row.id})

        return ProgramViewRead.model_validate(row)

    async def delete_view(self, view_id: int) -> None:
        user_only('Deleting a program view')

        row = await self.session.get(BountyProgramView, view_id)

        if row is None:
            raise NotFoundError('Program view', view_id)

        await self.session.delete(row)
        await self.commit()
        await self.announce('bounty.views', {'action': 'deleted', 'id': view_id})
