"""
Persisted workstation settings.
"""

from typing import Any, Optional

from pydantic import ValidationError

from app.core.exceptions import ConflictError, PermissionDeniedError
from app.core.redaction.channel import in_agent_call
from app.core.redaction.policy import EXPORT_DEFAULT, EXPORT_SETTING, MCP_DEFAULT, MCP_SETTING, export_decision
from app.repositories import AppSettingRepository
from app.schemas.settings import ExportRedactionPolicy, McpRedactionPolicy, RedactionSettings, RedactionSettingsUpdate
from app.services.base import BaseService


USER_ONLY = ('redaction.', 'intruder.', 'mcp.', 'setup.', 'notifications.', 'providers.', 'scans.research', 'oob.')
"""
Setting key prefixes only the user may write.
"""


class SettingService(BaseService):
    """
    Read and write key/value settings.
    """

    @property
    def settings(self) -> AppSettingRepository:
        """
        Setting repository bound to this unit of work.
        """

        return AppSettingRepository(self.session)

    async def get(self, key: str, default: Optional[Any] = None) -> Any:
        """
        Value of a setting.

        Args:
            key: Setting key.
            default: Value returned when the setting was never saved.

        Returns:
            Stored JSON value or the default.
        """

        setting = await self.settings.get_by_key(key)

        return default if setting is None else setting.value

    async def set(self, key: str, value: Any) -> None:
        """
        Save a setting.

        Args:
            key: Setting key.
            value: JSON-serialisable value.

        Raises:
            PermissionDeniedError: An agent tried to write a redaction policy
                or the Intruder agent policy.
        """

        if key.startswith(USER_ONLY) and in_agent_call():
            raise PermissionDeniedError('Redaction policies, the Intruder agent policy, the MCP switch and the setup state can only be changed by the user in the interface')

        await self.settings.put(key, value)
        await self.commit()

        await self.announce('settings.updated', {'key': key, 'value': value})

    async def redaction(self) -> RedactionSettings:
        """
        The MCP and export redaction policies.

        A stored value that no longer validates falls back to the default,
        which is the most restrictive policy.

        Returns:
            Both policies.
        """

        mcp = await self.get(MCP_SETTING, MCP_DEFAULT)
        export = await self.get(EXPORT_SETTING, EXPORT_DEFAULT)

        try:
            mcp_policy = McpRedactionPolicy.model_validate(mcp)

        except ValidationError:
            mcp_policy = McpRedactionPolicy.model_validate(MCP_DEFAULT)

        try:
            export_policy = ExportRedactionPolicy.model_validate(export)

        except ValidationError:
            export_policy = ExportRedactionPolicy.model_validate(EXPORT_DEFAULT)

        return RedactionSettings(mcp=mcp_policy, export=export_policy)

    async def export_redacts(self, reveal: Optional[bool]) -> bool:
        """
        Whether an export masks credentials, from the export policy.

        Args:
            reveal: The user's explicit choice for this export, if any.

        Raises:
            ConflictError: The policy asks and no choice was given.
            PermissionDeniedError: `reveal=true` while the policy redacts.
        """

        decision = export_decision((await self.redaction()).export.mode, reveal)

        if decision == 'ask':
            raise ConflictError('Choose whether this export includes secrets', details={'policy': EXPORT_SETTING, 'confirm': 'reveal=true or reveal=false'})

        return decision == 'redact'

    async def set_redaction(self, update: RedactionSettingsUpdate) -> RedactionSettings:
        """
        Change the redaction policies.

        Only the user may change them: inside an MCP call the change is
        refused, so an agent can never widen its own access.

        Args:
            update: New policies; an omitted policy keeps its value.

        Returns:
            Both policies after the change.

        Raises:
            PermissionDeniedError: The change was requested by an agent.
        """

        if in_agent_call():
            raise PermissionDeniedError(
                'Redaction policies can only be changed by the user in the interface',
                details = {'setting': 'redaction'},
            )

        current = await self.redaction()

        policies = RedactionSettings(
            mcp    = update.mcp or current.mcp,
            export = update.export or current.export,
        )

        await self.settings.put(MCP_SETTING, policies.mcp.model_dump())
        await self.settings.put(EXPORT_SETTING, policies.export.model_dump())
        await self.commit()

        await self.announce('settings.updated', {'key': 'redaction', 'value': policies.model_dump()})

        return policies
