"""
Body downloads under the export redaction policy.
"""

from dataclasses import replace
from typing import Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.exceptions import ConflictError
from app.core.redaction.export import prepare_body_export
from app.core.redaction.policy import EXPORT_SETTING
from app.runtime.flows import BodyContent
from app.schemas.proxy import BodyPart
from app.services.base import BaseService
from app.services.proxy_service import ProxyService
from app.services.setting_service import SettingService


class BodyExportService(BaseService):
    """
    Prepares a stored body for download as the export policy says.

    `redact` masks credentials (raw coded bytes are served decoded so they
    can be masked), `reveal` serves the stored bytes, and `ask` needs the
    user's explicit choice for every download.
    """

    def __init__(self, session: AsyncSession, bus: EventBus):
        super().__init__(session, bus)

        self.proxy = ProxyService(session, bus)
        self.settings = SettingService(session, bus)

    async def download(
        self,
        flow_id:  int,
        part:     BodyPart,
        decoded:  bool,
        reveal:   Optional[bool] = None,
    ) -> tuple[BodyContent, bool]:
        """
        The bytes to serve for a body download.

        Args:
            flow_id: Flow primary key.
            part: 'request' or 'response'.
            decoded: Remove content codings before returning.
            reveal: The user's choice for this download, if any.

        Returns:
            The content to serve, and whether it was redacted.

        Raises:
            NotFoundError: If the flow or body does not exist.
            ConflictError: The policy asks and no choice was given.
            PermissionDeniedError: An unredacted download was requested
                while the policy always redacts.
        """

        requested = await self.proxy.body(flow_id, part, decoded)
        plain = requested if decoded else await self.proxy.body(flow_id, part, True)
        policy = await self.settings.redaction()

        export = prepare_body_export(requested.data, plain.data, plain.media_type, policy.export.mode, reveal)

        if export.decision == 'ask' or export.data is None:
            raise ConflictError(
                'Choose whether this download includes secrets',
                details = {'policy': EXPORT_SETTING, 'confirm': 'reveal=true or reveal=false'},
            )

        media_type = plain.media_type if export.decoded else requested.media_type

        return replace(requested, data=export.data, media_type=media_type), export.decision == 'redact'
