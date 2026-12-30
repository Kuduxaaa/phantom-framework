"""
The background jobs of a running workstation
(`docs/architecture.md`, "Background work").

One table of everything that runs for as long as the application does
and belongs to no single runtime component: listeners on the event bus
and periodic checks. The container's supervisor keeps each one running.
"""

from app.core.background import every
from app.runtime.audit_seals import follow_audit_seals
from app.runtime.container import Container
from app.runtime.integrations import listeners
from app.runtime.remote_scans import SWEEP_SECONDS
from app.runtime.suspensions import follow_suspensions
from app.runtime.webhooks import follow_webhooks
from app.runtime.workflows import follow_workflows
from app.services.assets.recheck import follow_asset_recheck
from app.services.assets.schedule import follow_asset_sync
from app.services.bounty_schedule import follow_bounty_refresh
from app.services.data_policy import follow_workspace_policies
from app.services.revocation_service import follow_revocations
from app.services.scan_retention import follow_scan_retention
from app.services.scan_schedules import follow_scan_schedules
from app.services.scope_service import follow_scope_dates
from app.services.session_refresh import follow_session_refresh


def start_background_jobs(container: Container) -> None:
    """
    Start every background job under the container's supervisor.

    Args:
        container: A started container.
    """

    sessions = container.session_factory
    bus      = container.bus
    settings = container.settings
    start    = container.background.start

    start('revocations', lambda: follow_revocations(container))
    start('suspensions', lambda: follow_suspensions(container))
    start('remote-scans', lambda: every(SWEEP_SECONDS, container.remote_scans.sweep, 'Checking for silent scan workers failed'))
    start('webhooks', lambda: follow_webhooks(container))
    start('workflows', lambda: follow_workflows(container))
    start('audit-seals', lambda: follow_audit_seals(container))
    start('scope-dates', lambda: follow_scope_dates(sessions, bus))
    start('scan-schedules', lambda: follow_scan_schedules(sessions, bus, container.runner, container.registry))
    start('scan-retention', lambda: follow_scan_retention(sessions, bus))
    start('workspace-policies', lambda: follow_workspace_policies(sessions, bus))
    start('session-refresh', lambda: follow_session_refresh(sessions, bus, settings))
    start('asset-recheck', lambda: follow_asset_recheck(container))
    start('bounty-refresh', lambda: follow_bounty_refresh(sessions, bus, settings, lambda: getattr(container, 'bounty_transport', None)))

    for name, run in listeners(container.integrations).items():
        start(name, run)

    if settings.ASSET_SYNC_MINUTES > 0:
        start('asset-sync', lambda: follow_asset_sync(sessions, bus, settings.ASSET_SYNC_MINUTES))
