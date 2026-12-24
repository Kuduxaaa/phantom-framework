"""
First-run setup state.

The interface shows its onboarding until the user finishes it once. The
flag lives in `app_settings` under `setup.completed`. Only the user may
mark setup as finished.
"""

from app.core.exceptions import PermissionDeniedError
from app.core.redaction.channel import in_agent_call
from app.repositories import AppSettingRepository
from app.schemas.setup import SetupRead
from app.services.base import BaseService


SETUP_SETTING = 'setup.completed'
"""
Setting key of the setup flag.
"""


class SetupService(BaseService):
    """
    Read and finish the first-run setup.
    """

    @property
    def settings(self) -> AppSettingRepository:
        """
        Setting repository bound to this unit of work.
        """

        return AppSettingRepository(self.session)

    async def status(self) -> SetupRead:
        """
        The setup state.

        Returns:
            Whether setup is complete.
        """

        stored = await self.settings.get_by_key(SETUP_SETTING)

        return SetupRead(completed=stored is not None and stored.value is True)

    async def complete(self) -> SetupRead:
        """
        Mark setup as finished.

        Returns:
            The setup state after the change.

        Raises:
            PermissionDeniedError: The change was requested by an agent.
        """

        if in_agent_call():
            raise PermissionDeniedError(
                'Setup can only be finished by the user in the interface',
                details = {'setting': SETUP_SETTING},
            )

        await self.settings.put(SETUP_SETTING, True)
        await self.commit()

        await self.announce('settings.updated', {'key': SETUP_SETTING, 'value': True})

        return SetupRead(completed=True)
