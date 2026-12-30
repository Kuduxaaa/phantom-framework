"""
Application configuration.

All runtime settings are read from environment variables (or `backend/.env`).
Defaults are safe for a single-user local workstation: every network listener
binds to loopback unless explicitly configured otherwise.
"""

import secrets

from pathlib import Path
from typing import List, Literal, Optional

from pydantic import AliasChoices, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """
    Typed application settings.

    Attributes:
        PROJECT_NAME: Human readable product name.
        VERSION: Application version reported by the API.
        API_V1_PREFIX: Mount point of the v1 REST API.
        DEBUG: Enables verbose logging and SQL echo.
        DATABASE_URL: SQLAlchemy async URL. PostgreSQL in Docker, SQLite is
            accepted for local development and tests.
        SECRET_KEY: Server secret. Generated per process when not provided.
        CORS_ORIGINS: Browser origins allowed to call the API and to open
            the realtime WebSocket.
        ALLOWED_HOSTS: Accepted Host headers (protects against DNS
            rebinding while the API has no authentication).
        TEMPLATES_DIR: Directory with built-in YAML signature templates.
        SCAN_CONCURRENCY: Maximum number of scans executing at once.
        PROXY_HOST: Interface the intercepting proxy binds to.
        PROXY_PORT: Port the intercepting proxy listens on.
        PROXY_BODY_LIMIT: Maximum stored bytes per request/response body;
            also the largest body that can be edited in intercept.
        PROXY_INTERCEPT_TIMEOUT: Seconds a message is held in intercept
            before it is forwarded unchanged.
        PROXY_CA_DIR: Directory holding the interception CA certificate.
        PROXY_ADVERTISE_HOST: Address users should configure in their
            browser when it differs from the bind address (Docker).
        PROXY_ADVERTISE_PORT: Port users should configure (Docker port map).
        PROXY_REQUIRE_AUTH: Ask other machines for the proxy password even
            when the deployment fixes the address (Docker, where the
            port map decides who can reach it).
        PHANTOM_CONFIG_KEY: Fernet key for configuration values encrypted
            at rest. Takes precedence over CONFIG_KEY_FILE.
        CONFIG_KEY_FILE: Persisted Fernet key, created once (mode 0600)
            when PHANTOM_CONFIG_KEY is not set; never regenerated.
        BROWSER_DIR: Profiles of the research browsers, one directory per
            workspace (env PHANTOM_BROWSER_DIR).
        BROWSER_EXECUTABLE: Chrome, Chromium or Edge to launch (env
            PHANTOM_BROWSER); found on the system when unset.
        BOUNTY_REFRESH_HOURS: Refresh the scope of watched programs when
            it is older than this (env PHANTOM_BOUNTY_REFRESH_HOURS; 0
            turns scheduled refresh off).
        ASSET_SYNC_MINUTES: Sync the asset inventory from its
            recorded research this often (env PHANTOM_ASSET_SYNC_MINUTES;
            0 turns it off). Passive: nothing is sent to targets.
        BROWSER_HEADLESS: Launch research browsers without a window
            (servers and tests).
        OOB_URL: Public address targets can reach Phantom at, for
            out-of-band callbacks (env PHANTOM_OOB_URL, for example
            https://phantom.example.com). Unset: signatures that need a
            callback are skipped and the OOB tool cannot hand out URLs.
        ACCESS_TOKEN: Shared secret (env PHANTOM_ACCESS_TOKEN) every API
            request must prove when set: a session cookie from sign-in or
            a bearer token (`docs/reference/access.md`). Unset: no
            sign-in, for loopback use.
        API_HOST: Address the API is served on (the launcher's bind
            address; Docker sets 0.0.0.0). The development MCP mode is
            refused unless it is a loopback address.
        API_PORT: Port the API is served on (set by the launcher);
            provider requests are never sent to it.
        MCP_AUTH: `token` (default): MCP requires a personal access
            token. `dev` (env PHANTOM_MCP_AUTH): every MCP request acts
            with every grant, for local experiments only.
        AGENT_INACTIVE_SECONDS: Seconds without a request after which a
            connected agent is shown as disconnected.
        BRIDGE_HEARTBEAT_SECONDS: Seconds between keep-alive comments
            on an idle Bridge event stream.
        BRIDGE_SWEEP_SECONDS: Seconds between Bridge sweeps (expired
            leases, deadlines and approvals, event retention, context
            persistence).
        BRIDGE_LEASE_SECONDS: Default task lease of a claim.
        AGENT_APPROVALS: Whether agents ask before starting scans and
            attacks (`ask`) until the user changes it in Settings > Privacy.
        BRIDGE_APPROVAL_MINUTES: Default lifetime of an approval request.
        BRIDGE_EVENT_RETENTION: Newest Bridge events kept.
        BRIDGE_EVENT_MAX_DAYS: Bridge events older than this are deleted.
        FILES_DIR: Root of the managed workspace file storage (env
            PHANTOM_FILES_DIR).
        PLUGINS_DIR: Installed plugin packages (env PHANTOM_PLUGINS_DIR),
            one folder per plugin and version.
        INTEL_DIR: The local CVE library (env PHANTOM_INTEL_DIR).
        FILES_MAX_BYTES: Largest file one upload or save may store.
        API_MAX_BODY_BYTES: Largest request body any other route reads.
        TRACE_SLOW_MS: Requests slower than this are logged with their trace ID.
        FILES_WORKSPACE_QUOTA: Bytes of file contents all files may keep.
        FILES_REVISIONS_KEPT: Newest revisions kept per file.
        FILES_REVISION_BYTES: Bytes the revisions of one file may keep;
            the newest revision is always kept.
        SANDBOX_ENABLED: Whether the agent may use the sandbox (this and
            the settings below also as env PHANTOM_SANDBOX_...).
        SANDBOX_IMAGE: Debian-based image of its containers.
        SANDBOX_TIMEOUT: Seconds a command may run when it does not say.
        SANDBOX_MAX_TIMEOUT: Most seconds a command may ask for.
        SANDBOX_MEMORY_MB: Memory limit of each container.
        SANDBOX_CPUS: CPU cores each container may use.
        SANDBOX_PIDS: Most processes in each container.
        SANDBOX_IDLE_SECONDS: An unused container is stopped after this.
        SANDBOX_DOCKER_HOST: Docker daemon to use; the environment's own
            when unset.
        SANDBOX_OPS_ENABLED: Whether a run may get an operations sandbox of
            its own (`docs/design/engagement-sandbox.md`); off by default.
        SANDBOX_OPS_MAX: Most operations sandboxes open at once.
        SEARCH_URL: SearXNG server the agent searches the web with (env
            PHANTOM_SEARCH_URL); it has to allow the json format.
        SEARCH_KEY: Tavily key used when no SearXNG server is set (env
            PHANTOM_SEARCH_KEY).
    """

    model_config = SettingsConfigDict(
        env_file       = BACKEND_DIR / '.env',
        case_sensitive = True,
        extra          = 'ignore',
    )

    PROJECT_NAME: str = 'Phantom'
    VERSION: str = '0.2.0'
    API_V1_PREFIX: str = '/api/v1'
    DEBUG: bool = False

    DATABASE_URL: str = f'sqlite+aiosqlite:///{(BACKEND_DIR / "phantom.db").as_posix()}'
    SECRET_KEY: str = Field(default_factory=lambda: secrets.token_urlsafe(32))

    CORS_ORIGINS: List[str] = [
        'http://127.0.0.1:5173',
        'http://localhost:5173',
    ]

    ALLOWED_HOSTS: List[str] = [
        '127.0.0.1',
        'localhost',
        '[::1]',
        'testserver',
    ]

    TEMPLATES_DIR: Path = BACKEND_DIR / 'templates'

    SCAN_CONCURRENCY: int = Field(default=2, ge=1, le=32)

    PROXY_HOST: str = '127.0.0.1'
    PROXY_PORT: int = Field(default=8080, ge=1, le=65535)
    PROXY_BODY_LIMIT: int = Field(default=512 * 1024, ge=0)
    PROXY_INTERCEPT_TIMEOUT: float = Field(default=300.0, gt=0, le=86_400)
    PROXY_CA_DIR: Path = Path.home() / '.ph-proxy'
    PROXY_ADVERTISE_HOST: Optional[str] = None
    PROXY_ADVERTISE_PORT: Optional[int] = Field(default=None, ge=1, le=65535)
    PROXY_REQUIRE_AUTH: bool = False

    PHANTOM_CONFIG_KEY: Optional[SecretStr] = None
    CONFIG_KEY_FILE: Path = Path.home() / '.phantom' / 'config.key'

    OOB_URL: Optional[str] = Field(default=None, validation_alias=AliasChoices('PHANTOM_OOB_URL', 'OOB_URL'))
    ACCESS_TOKEN: Optional[SecretStr] = Field(default=None, validation_alias=AliasChoices('PHANTOM_ACCESS_TOKEN', 'ACCESS_TOKEN'))
    API_HOST: str = '127.0.0.1'
    API_PORT: int = Field(default=8000, ge=1, le=65535)
    MCP_AUTH: Literal['token', 'dev'] = Field(default='token', validation_alias=AliasChoices('PHANTOM_MCP_AUTH', 'MCP_AUTH'))
    AGENT_INACTIVE_SECONDS: int = Field(default=300, ge=10, le=86_400)
    AGENT_APPROVALS: Literal['ask', 'allowed'] = 'ask'

    BRIDGE_HEARTBEAT_SECONDS: float = Field(default=15.0, gt=0, le=300)
    BRIDGE_SWEEP_SECONDS: float = Field(default=5.0, gt=0, le=300)
    BRIDGE_LEASE_SECONDS: int = Field(default=60, ge=1, le=3600)
    BRIDGE_APPROVAL_MINUTES: int = Field(default=30, ge=1, le=1440)
    BRIDGE_EVENT_RETENTION: int = Field(default=50_000, ge=100, le=5_000_000)
    BRIDGE_EVENT_MAX_DAYS: int = Field(default=30, ge=1, le=3650)

    BROWSER_DIR: Path = Field(default=Path.home() / '.phantom' / 'browser', validation_alias=AliasChoices('PHANTOM_BROWSER_DIR', 'BROWSER_DIR'))
    BROWSER_EXECUTABLE: Optional[str] = Field(default=None, validation_alias=AliasChoices('PHANTOM_BROWSER', 'BROWSER_EXECUTABLE'))
    BROWSER_HEADLESS: bool = False
    ASSET_SYNC_MINUTES: int = Field(default=60, ge=0, le=10_080, validation_alias=AliasChoices('PHANTOM_ASSET_SYNC_MINUTES', 'ASSET_SYNC_MINUTES'))
    BOUNTY_REFRESH_HOURS: int = Field(default=12, ge=0, le=720, validation_alias=AliasChoices('PHANTOM_BOUNTY_REFRESH_HOURS', 'BOUNTY_REFRESH_HOURS'))
    FILES_DIR: Path = Field(default=Path.home() / '.phantom' / 'files', validation_alias=AliasChoices('PHANTOM_FILES_DIR', 'FILES_DIR'))
    PLUGINS_DIR: Path = Field(default=Path.home() / '.phantom' / 'plugins', validation_alias=AliasChoices('PHANTOM_PLUGINS_DIR', 'PLUGINS_DIR'))
    INTEL_DIR: Path = Field(default=Path.home() / '.phantom' / 'intel', validation_alias=AliasChoices('PHANTOM_INTEL_DIR', 'INTEL_DIR'))
    FILES_MAX_BYTES: int = Field(default=100 * 1_048_576, ge=1)
    API_MAX_BODY_BYTES: int = Field(default=32 * 1_048_576, ge=1024)
    TRACE_SLOW_MS: int = Field(default=2000, ge=1)
    FILES_WORKSPACE_QUOTA: int = Field(default=5 * 1_073_741_824, ge=1)
    FILES_REVISIONS_KEPT: int = Field(default=50, ge=1, le=10_000)
    FILES_REVISION_BYTES: int = Field(default=1_073_741_824, ge=1)
    SANDBOX_ENABLED: bool = Field(default=True, validation_alias=AliasChoices('PHANTOM_SANDBOX_ENABLED', 'SANDBOX_ENABLED'))
    SANDBOX_IMAGE: str = Field(default='debian:stable-slim', validation_alias=AliasChoices('PHANTOM_SANDBOX_IMAGE', 'SANDBOX_IMAGE'))
    SANDBOX_TIMEOUT: float = Field(default=300.0, ge=1, le=7200, validation_alias=AliasChoices('PHANTOM_SANDBOX_TIMEOUT', 'SANDBOX_TIMEOUT'))
    SANDBOX_MAX_TIMEOUT: float = Field(default=1800.0, ge=1, le=7200, validation_alias=AliasChoices('PHANTOM_SANDBOX_MAX_TIMEOUT', 'SANDBOX_MAX_TIMEOUT'))
    SANDBOX_MEMORY_MB: int = Field(default=1024, ge=128, le=65_536, validation_alias=AliasChoices('PHANTOM_SANDBOX_MEMORY_MB', 'SANDBOX_MEMORY_MB'))
    SANDBOX_CPUS: float = Field(default=2.0, gt=0, le=64, validation_alias=AliasChoices('PHANTOM_SANDBOX_CPUS', 'SANDBOX_CPUS'))
    SANDBOX_PIDS: int = Field(default=512, ge=16, le=16_384, validation_alias=AliasChoices('PHANTOM_SANDBOX_PIDS', 'SANDBOX_PIDS'))
    SANDBOX_IDLE_SECONDS: int = Field(default=1800, ge=60, le=86_400, validation_alias=AliasChoices('PHANTOM_SANDBOX_IDLE_SECONDS', 'SANDBOX_IDLE_SECONDS'))
    SANDBOX_DOCKER_HOST: Optional[str] = Field(default=None, validation_alias=AliasChoices('PHANTOM_SANDBOX_DOCKER_HOST', 'SANDBOX_DOCKER_HOST'))
    SANDBOX_OPS_ENABLED: bool = Field(default=False, validation_alias=AliasChoices('PHANTOM_SANDBOX_OPS_ENABLED', 'SANDBOX_OPS_ENABLED'))
    SANDBOX_OPS_MAX: int = Field(default=2, ge=1, le=32, validation_alias=AliasChoices('PHANTOM_SANDBOX_OPS_MAX', 'SANDBOX_OPS_MAX'))

    SEARCH_URL: Optional[str] = Field(default=None, validation_alias=AliasChoices('PHANTOM_SEARCH_URL', 'SEARCH_URL'))
    SEARCH_KEY: Optional[SecretStr] = Field(default=None, validation_alias=AliasChoices('PHANTOM_SEARCH_KEY', 'SEARCH_KEY'))


settings = Settings()
