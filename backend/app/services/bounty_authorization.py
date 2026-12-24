"""
Withdrawn or stale authorization (`docs/guides/programs.md`).

When the platform stops confirming that a workspace may be tested (its
program closes, stops being listed for the account, or the account
itself is refused), Phantom turns active testing off for the linked
workspace, with the reason, instead of carrying on: the engagement gate then
refuses new scans, attacks, Repeater sends and replays, and
`workspace.testing_suspended` lets the runtime stop the scans and attacks
already running (`runtime/suspensions.py`). Only the user turns testing
back on.
"""

from dataclasses import replace
from typing import Iterable, Tuple

from app.core.engagement import rules_from
from app.models import BountyProgram, current_workspace
from app.services.base import BaseService
from app.services.notifications import notify


SUSPENDED = 'workspace.testing_suspended'

ENGAGEMENT = 'engagement.updated'


async def suspend_testing(service: BaseService, withdrawn: Iterable[Tuple[BountyProgram, str]]) -> bool:
    """
    Turn active testing off when the program in use lost its authorization;
    testing already off is left as it is.

    Returns:
        Whether testing was turned off now.
    """

    for program, reason in withdrawn:
        if not program.in_use:
            continue

        workspace = await current_workspace(service.session)

        if workspace is None:
            continue

        rules = rules_from(workspace.engagement)

        if not rules.active_testing:
            continue

        workspace.engagement = replace(rules, active_testing=False, paused_reason=reason[:300]).to_json()
        workspace.policy_version = (workspace.policy_version or 1) + 1

        await service.session.commit()
        await service.announce(ENGAGEMENT, {'suspended': True})
        await service.announce(SUSPENDED, {'program_id': program.id, 'reason': reason})
        await notify(
            service.session, service.bus, 'testing_suspended',
            f'{workspace.name}: active testing turned off',
            f'{reason} Running scans and attacks were stopped. Check the program, then turn active testing on again if you may still test it.',
            f'/programs?program={program.id}', 'suspended',
        )

        return True

    return False
