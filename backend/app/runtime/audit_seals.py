"""
Sealing the audit trail every minute (`app.core.audit_chain`).
"""

from typing import Any

from app.core.background import every
from app.services.agents.audit_seals import AuditSeals


SEAL_SECONDS = 60.0


async def follow_audit_seals(container: Any) -> None:
    """
    Seal new audit rows until cancelled.
    """

    async def seal() -> None:
        async with container.session_factory() as session:
            await AuditSeals(session).seal()

    await every(SEAL_SECONDS, seal, 'The audit trail could not be sealed', at_once=True)
