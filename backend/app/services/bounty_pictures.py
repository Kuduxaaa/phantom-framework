"""
Program pictures (`docs/guides/programs.md`, "Pictures").

The platform names a picture for most programs. Phantom downloads it the
first time the interface asks (`app.services.pictures`: HTTPS only,
limited in size, recognised from its bytes) and serves the stored copy
from then on. A download that fails is remembered and tried again only
after `RETRY_AFTER`, so a missing picture costs one request a week, not
one per page view. When the platform gives a new address, the picture is
downloaded again.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

import httpx

from sqlalchemy.exc import IntegrityError

from app.core.clock import aware
from app.core.exceptions import InvalidValueError, NotFoundError, ServiceUnavailableError
from app.models.bounty import BountyProgram
from app.models.program_picture import ProgramPicture
from app.services.base import BaseService
from app.services.pictures import checked, download, program_picture
from app.utils.logger import logger


RETRY_AFTER = timedelta(days=7)


def usable(row: Optional[ProgramPicture], url: str, now: datetime) -> bool:
    """
    Whether the stored row answers for `url`: it came from that address
    and holds the picture, or its failure is recent enough to keep.
    """

    if row is None or row.source_url != url:
        return False

    return row.data is not None or now - aware(row.fetched_at) < RETRY_AFTER


class ProgramPictureService(BaseService):
    """
    Read a program's picture, downloading it on first use.
    """

    async def read(self, program_id: int, transport: Optional[httpx.AsyncBaseTransport] = None) -> Tuple[bytes, str]:
        """
        Raises:
            NotFoundError: No such program, it has no picture, or the
                picture could not be downloaded.
        """

        program = await self.session.get(BountyProgram, program_id)

        if program is None:
            raise NotFoundError('Program', program_id)

        url = program_picture(program)

        if url is None:
            raise NotFoundError('Program picture', program_id)

        row = await self.session.get(ProgramPicture, program_id)
        now = datetime.now(timezone.utc)

        if not usable(row, url, now):
            row = await self.fetch(program_id, url, row, now, transport)

        if row.data is None or row.mime is None:
            raise NotFoundError('Program picture', program_id)

        return row.data, row.mime

    async def fetch(self, program_id: int, url: str, row: Optional[ProgramPicture], now: datetime, transport: Optional[httpx.AsyncBaseTransport]) -> ProgramPicture:
        """
        Download the picture and store it, or store the failure.
        """

        data: Optional[bytes] = None
        mime: Optional[str] = None

        try:
            data = await download(url, transport)
            mime = checked(data)

        except (InvalidValueError, ServiceUnavailableError) as error:
            logger.info('No picture for program %d: %s', program_id, error.message)
            data = None

        if row is None:
            row = ProgramPicture(program_id=program_id)
            self.session.add(row)

        row.data, row.mime, row.source_url, row.fetched_at = data, mime, url, now

        try:
            await self.commit()

        except IntegrityError:
            await self.session.rollback()
            stored = await self.session.get(ProgramPicture, program_id)

            if stored is None:
                raise

            return stored

        return row
