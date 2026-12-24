"""
Schemas of the first-run setup state (`GET /system/setup`,
`POST /system/setup/complete`).
"""

from pydantic import BaseModel


class SetupRead(BaseModel):
    """
    Whether the workstation was set up.
    """

    completed: bool
