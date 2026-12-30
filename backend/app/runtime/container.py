"""
Runtime container.

Holds the long-lived components of a running workstation (event bus, scan
runner, proxy runtime, Intruder executor, Repeater sends in flight,
engine registry, agent runtime, Agent Bridge, model provider turns, workspace
file storage) and manages their lifecycle. One container is created
per application instance, which keeps tests isolated and avoids
module-level singletons.
"""

import asyncio
import time

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Tuple

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.background import Supervisor
from app.core.events import EventBus, InMemoryEventBus
from app.core.proxy.config import ProxySettings
from app.engines import engine_registry
from app.engines.registry import EngineRegistry
from app.models import current_workspace
from app.runtime.agents import AgentRuntime
from app.runtime.autopilot import AutopilotRuntime
from app.runtime.bridge import BridgeRuntime
from app.runtime.browser import BrowserRuntime
from app.runtime.browser_drive import BrowserDriveRuntime
from app.runtime.page_crawl import PageCrawlRuntime
from app.runtime.files import FilesRuntime
from app.runtime.access import AccessRuntime
from app.runtime.remote_scans import RemoteScans
from app.runtime.research import ResearchRuntime
from app.runtime.plan_drive import PlanDriveRuntime
from app.runtime.recon import ReconRuntime
from app.runtime.intruder import IntruderRuntime
from app.runtime.integrations import IntegrationRuntime
from app.runtime.providers import ProviderRuntime
from app.runtime.proxy_runtime import ProxyRuntime
from app.runtime.repeater import RepeaterRuntime
from app.runtime.engagement import EngagementRuntime
from app.runtime.safety import SafetyRuntime
from app.runtime.operations import OperationsRuntime
from app.runtime.sandbox import SandboxRuntime
from app.runtime.scan_runner import ScanRunner
from app.services.setting_service import SettingService
from app.services.signature_service import SignatureService
from app.services.notes.backing import backfill_note_files
from app.services.payloads import sync_builtin_payloads
from app.services.skills import sync_builtin_skills
from app.utils.logger import logger
from app.core.oob import SETTING as OOB_SETTING, OobStore


STOP_LIMIT = 8.0

LEAST_STOP = 0.5


@dataclass
class Container:
    """
    Long-lived runtime components.

    Attributes:
        settings: Application settings.
        session_factory: Database session factory.
        bus: Event bus.
        registry: Engine registry.
        runner: Scan runner.
        remote_scans: Scans claimed by private execution environments.
        proxy: Proxy runtime.
        intruder: Intruder executor.
        repeater: Repeater sends in flight.
        agents: Token pepper, MCP authentication mode, open agent streams.
        bridge: Agent Bridge recovery, sweeps and in-memory state.
        providers: Model provider turns, egress ports, the tool registry.
        integrations: Listening to Slack and Linear, and answering there.
        files: Workspace file storage, limits and housekeeping.
        safety: The emergency stop of all active work.
        engagement: Engagement rules, daily request counts and decisions.
        browser: The research browser.
        drive: Their sessions, and who drives them.
        recon: The recon runs being carried out.
        oob: Out-of-band callback tokens and the interactions they got.
        sandbox: The containers the agent's external tools run in.
        operations: The sandboxes runs have for themselves.
        autopilot: The autopilot runs going on this workstation.
        plan_drive: The operation plans a model is carrying out.
        background: Keeps the background jobs running (`app.runtime.background`).
    """

    settings:        Settings
    session_factory: async_sessionmaker[AsyncSession]
    bus:             EventBus
    registry:        EngineRegistry
    runner:          ScanRunner
    remote_scans:    RemoteScans
    autopilot:       AutopilotRuntime
    plan_drive:      PlanDriveRuntime
    proxy:           ProxyRuntime
    intruder:        IntruderRuntime
    access:          AccessRuntime
    recon:           ReconRuntime
    repeater:        RepeaterRuntime
    agents:          AgentRuntime
    bridge:          BridgeRuntime
    providers:       ProviderRuntime
    integrations:    IntegrationRuntime
    files:           FilesRuntime
    safety:          SafetyRuntime
    engagement:      EngagementRuntime
    browser:         BrowserRuntime
    drive:           BrowserDriveRuntime
    oob:             OobStore
    sandbox:         SandboxRuntime
    operations:      OperationsRuntime
    background:      Supervisor

    @classmethod
    def build(cls, settings: Settings, session_factory: async_sessionmaker[AsyncSession]) -> 'Container':
        """
        Wire the runtime components together.

        Args:
            settings: Application settings.
            session_factory: Database session factory.

        Returns:
            A container ready to be started.
        """

        bus = InMemoryEventBus()

        runner = ScanRunner(
            session_factory = session_factory,
            bus             = bus,
            registry        = engine_registry,
            concurrency     = settings.SCAN_CONCURRENCY,
        )
        runner.settings = settings

        proxy = ProxyRuntime(
            session_factory   = session_factory,
            bus               = bus,
            ca_dir            = str(settings.PROXY_CA_DIR),
            advertise_host    = settings.PROXY_ADVERTISE_HOST,
            advertise_port    = settings.PROXY_ADVERTISE_PORT,
            intercept_timeout = settings.PROXY_INTERCEPT_TIMEOUT,
            ca_cert_url       = f'{settings.API_V1_PREFIX}/proxy/ca.pem',
            require_auth      = settings.PROXY_REQUIRE_AUTH,
            app_settings      = settings,
            settings          = ProxySettings(
                host       = settings.PROXY_HOST,
                port       = settings.PROXY_PORT,
                body_limit = settings.PROXY_BODY_LIMIT,
            ),
        )

        intruder = IntruderRuntime(
            session_factory = session_factory,
            bus             = bus,
            budget          = proxy.capture.budget,
            api_prefix      = settings.API_V1_PREFIX,
        )

        access = AccessRuntime(
            session_factory = session_factory,
            bus             = bus,
            api_prefix      = settings.API_V1_PREFIX,
        )

        agents = AgentRuntime(settings)
        bridge = BridgeRuntime(session_factory, bus, agents)
        safety = SafetyRuntime(session_factory, bus)
        repeater = RepeaterRuntime(settings.API_V1_PREFIX)
        engagement = EngagementRuntime(session_factory, safety, bus=bus, approvals=settings.AGENT_APPROVALS)

        runner.halted = lambda: safety.halted
        runner.safety = safety
        intruder.safety = safety
        access.safety = safety
        repeater.safety = safety
        repeater.settings = settings
        runner.engagement = engagement

        oob = OobStore(settings.OOB_URL)
        runner.oob = oob
        intruder.engagement = engagement
        intruder.settings = settings
        access.engagement = engagement
        access.settings = settings
        runner.access = access
        repeater.engagement = engagement

        runner.pages = PageCrawlRuntime(settings.BROWSER_EXECUTABLE, proxy, safety)
        providers = ProviderRuntime(session_factory, bus, agents, bridge, settings)
        runner.research = ResearchRuntime(session_factory, bus, settings, providers, agents, safety, engagement, oob=oob)
        browser = BrowserRuntime(settings.BROWSER_DIR, settings.BROWSER_EXECUTABLE, settings.BROWSER_HEADLESS, proxy)
        autopilot = AutopilotRuntime(session_factory, bus, runner, engine_registry)
        sandbox = SandboxRuntime(settings)

        return cls(
            settings        = settings,
            session_factory = session_factory,
            bus             = bus,
            registry        = engine_registry,
            runner          = runner,
            remote_scans    = RemoteScans(session_factory, bus, runner),
            proxy           = proxy,
            intruder        = intruder,
            access          = access,
            recon           = ReconRuntime(session_factory, bus, settings, safety, engagement),
            repeater        = repeater,
            agents          = agents,
            bridge          = bridge,
            providers       = providers,
            integrations    = IntegrationRuntime(session_factory, bus, settings, providers, agents, safety),
            files           = FilesRuntime(settings, session_factory, bus),
            safety          = safety,
            engagement      = engagement,
            browser         = browser,
            drive           = BrowserDriveRuntime(browser, proxy, bus, safety),
            oob             = oob,
            sandbox         = sandbox,
            operations      = OperationsRuntime(settings, sandbox, lambda: safety.halted),
            autopilot       = autopilot,
            plan_drive      = PlanDriveRuntime(session_factory, bus, settings, providers, agents, safety, engagement, oob=oob),
            background      = Supervisor(),
        )

    async def start(self) -> None:
        """
        Make the workspace on a first run, sync built-in signatures and
        skills, give every note its Markdown file, and start background
        components.
        """

        async with self.session_factory() as session:
            await current_workspace(session)
            await session.commit()

        if self.settings.TEMPLATES_DIR.is_dir():
            async with self.session_factory() as session:
                count = await SignatureService(session, self.bus).sync_builtin(self.settings.TEMPLATES_DIR)

            logger.info('Synced %d built-in signatures', count)

        await sync_builtin_skills(self.session_factory, self.bus)
        await sync_builtin_payloads(self.session_factory, self.bus)
        await backfill_note_files(self.session_factory)
        async with self.session_factory() as session:
            self.oob.use(await SettingService(session, self.bus).get(OOB_SETTING))

        await self.safety.load()
        await self.operations.close_all()
        await self.engagement.start()
        await self.files.start()
        await self.runner.start()
        await self.proxy.open()
        await self.intruder.recover()
        await self.access.recover()
        await self.recon.recover()
        await self.autopilot.recover()
        await self.plan_drive.recover()
        await self.bridge.start()
        await self.providers.start()

    async def stop(self, limit: float = STOP_LIMIT) -> None:
        """
        Stop every component, those that send traffic before those they
        send it through. One that fails or hangs is logged and does not
        keep the others from stopping.

        Args:
            limit: Seconds for all of them together; each still gets
                `LEAST_STOP` once they are used up.
        """

        steps: Tuple[Tuple[str, Callable[[], Awaitable[Any]]], ...] = (
            ('plan runs', self.plan_drive.close),
            ('browser sessions', self.drive.close),
            ('browser', self.browser.close),
            ('model providers', self.providers.stop),
            ('bridge', self.bridge.stop),
            ('repeater', self.repeater.close),
            ('autopilot', self.autopilot.close),
            ('recon', self.recon.close),
            ('access checks', self.access.close),
            ('intruder', self.intruder.close),
            ('proxy', self.proxy.close),
            ('scan runner', self.runner.stop),
            ('operations sandboxes', self.operations.close_all),
            ('sandbox', self.sandbox.stop),
            ('engagement', self.engagement.stop),
        )

        deadline = time.monotonic() + limit

        for name, stop in steps:
            try:
                await asyncio.wait_for(stop(), max(deadline - time.monotonic(), LEAST_STOP))

            except asyncio.TimeoutError:
                logger.warning('The %s did not stop in time; continuing shutdown', name)

            except Exception:
                logger.exception('The %s could not be stopped cleanly', name)
