"""
Plugins (`docs/plugins/index.md`): the user installs, consents to,
disables, pins and removes them. Agents cannot manage or call plugins.
"""

from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Depends, File, Query, Request, Response, UploadFile, status

from app.api.deps import BodyExports, ContainerDep, SessionDep
from app.api.v1.settings import refuse_agent_transport
from app.core.exceptions import InvalidValueError, PayloadTooLargeError
from app.core.plugins.package import MAX_ARCHIVE
from app.core.plugins.signing import MAX_SIGNATURE, SigningError, signature_text
from app.core.redaction import redact_headers
from app.runtime.webhooks import refused_ports
from app.schemas.plugin import (
    CatalogCreate, CatalogInstall, CatalogRead, PluginContribution, PluginEnable, PluginPolicy, PluginRead, PluginRenderRead, PluginUpdate, PublisherCreate, PublisherRead,
)
from app.schemas.proxy import BodyPart
from app.services.plugins import PluginCalls, PluginRegistry
from app.services.plugins.catalogs import Catalogs
from app.services.plugins.publishers import Publishers
from app.services.proxy_service import ProxyService


def user_only(request: Request) -> None:
    """
    Refuse requests that arrive through an agent transport.
    """

    refuse_agent_transport(request, 'plugins', 'Plugins')


router = APIRouter(tags=['plugins'], dependencies=[Depends(user_only)])


def registry(session: SessionDep, container: ContainerDep) -> PluginRegistry:
    return PluginRegistry(session, container.settings.PLUGINS_DIR)


@router.get('/plugins', response_model=List[PluginRead])
async def list_plugins(session: SessionDep, container: ContainerDep) -> List[PluginRead]:
    """
    Installed plugins with their permissions, contributions and state.
    """

    return await registry(session, container).list()


@router.get('/plugins/contributions', response_model=List[PluginContribution])
async def list_contributions(
    session:   SessionDep,
    container: ContainerDep,
    kind:      Optional[Literal['report_format', 'importer', 'renderer']] = Query(default=None),
) -> List[PluginContribution]:
    """
    What the enabled plugins add: report formats, importers, renderers.
    """

    return await registry(session, container).contributions(kind)


@router.post('/plugins', response_model=PluginRead, status_code=status.HTTP_201_CREATED)
async def install_plugin(
    session:   SessionDep,
    container: ContainerDep,
    file:      Annotated[UploadFile, File(description='Plugin package (zip), at most 5 MiB.')],
    signature: Annotated[Optional[UploadFile], File(description='The package signature (.sig), when it is signed.')] = None,
) -> PluginRead:
    """
    Install a package, or update the installed plugin with the same id.
    Nothing in the package runs here: a new plugin stays disabled until
    the user grants its permissions; an update that asks for more is
    disabled again; a pinned plugin refuses updates (409). A signature
    must verify against a trusted publisher; unsigned packages are
    refused while signatures are required.
    """

    data = await file.read(MAX_ARCHIVE + 1)

    if len(data) > MAX_ARCHIVE:
        raise PayloadTooLargeError(f'A plugin package is at most {MAX_ARCHIVE // 1_048_576} MiB')

    try:
        signed = signature_text(await signature.read(MAX_SIGNATURE + 1)) if signature is not None else None

    except SigningError as error:
        raise InvalidValueError(str(error), details={'field': 'signature'}) from error

    return await registry(session, container).install(data, signed)


@router.get('/plugins/publishers', response_model=List[PublisherRead])
async def list_publishers(session: SessionDep, container: ContainerDep) -> List[PublisherRead]:
    """
    Publishers whose signing keys the user trusts.
    """

    return await Publishers(session, container.bus).list()


@router.post('/plugins/publishers', response_model=PublisherRead, status_code=status.HTTP_201_CREATED)
async def add_publisher(payload: PublisherCreate, session: SessionDep, container: ContainerDep) -> PublisherRead:
    """
    Trust a publisher's Ed25519 public key (base64).
    """

    return await Publishers(session, container.bus).add(payload)


@router.delete('/plugins/publishers/{publisher_id}', status_code=status.HTTP_204_NO_CONTENT)
async def remove_publisher(publisher_id: int, session: SessionDep, container: ContainerDep) -> Response:
    """
    Stop trusting a publisher's key.
    """

    await Publishers(session, container.bus).remove(publisher_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


def catalogs(session: SessionDep, container: ContainerDep) -> Catalogs:
    return Catalogs(session, container.settings.PLUGINS_DIR, refused_ports(container), getattr(container, 'catalog_transport', None))


@router.get('/plugins/catalogs', response_model=List[CatalogRead])
async def list_catalogs(session: SessionDep, container: ContainerDep) -> List[CatalogRead]:
    """
    The catalogs the user added, with each entry's trust indicators.
    """

    return await catalogs(session, container).list()


@router.post('/plugins/catalogs', response_model=CatalogRead, status_code=status.HTTP_201_CREATED)
async def add_catalog(payload: CatalogCreate, session: SessionDep, container: ContainerDep) -> CatalogRead:
    """
    Add a catalog by its https address; it is read at once.
    """

    return await catalogs(session, container).add(payload)


@router.post('/plugins/catalogs/{catalog_id}/refresh', response_model=CatalogRead)
async def refresh_catalog(catalog_id: int, session: SessionDep, container: ContainerDep) -> CatalogRead:
    """
    Read a catalog again; a failure is shown on it and its last entries stay.
    """

    return await catalogs(session, container).refresh(catalog_id)


@router.delete('/plugins/catalogs/{catalog_id}', status_code=status.HTTP_204_NO_CONTENT)
async def remove_catalog(catalog_id: int, session: SessionDep, container: ContainerDep) -> Response:
    """
    Remove a catalog; plugins installed from it stay.
    """

    await catalogs(session, container).remove(catalog_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post('/plugins/catalogs/{catalog_id}/install', response_model=PluginRead, status_code=status.HTTP_201_CREATED)
async def install_from_catalog(catalog_id: int, payload: CatalogInstall, session: SessionDep, container: ContainerDep) -> PluginRead:
    """
    Download a catalog entry's package, check its SHA-256 against the
    catalog, and install it like a file (disabled until consent).
    """

    return await catalogs(session, container).install(catalog_id, payload.plugin_id)


@router.get('/plugins/policy', response_model=PluginPolicy)
async def plugin_policy(session: SessionDep, container: ContainerDep) -> PluginPolicy:
    """
    Whether only signed plugins can be installed.
    """

    return await Publishers(session, container.bus).policy()


@router.put('/plugins/policy', response_model=PluginPolicy)
async def set_plugin_policy(payload: PluginPolicy, session: SessionDep, container: ContainerDep) -> PluginPolicy:
    """
    Require signatures from trusted publishers, or allow unsigned plugins.
    """

    return await Publishers(session, container.bus).set_policy(payload)


@router.post('/plugins/{plugin_id}/enable', response_model=PluginRead)
async def enable_plugin(plugin_id: str, payload: PluginEnable, session: SessionDep, container: ContainerDep) -> PluginRead:
    """
    Consent: grant exactly the permissions the plugin asks for, and run it.
    """

    return await registry(session, container).enable(plugin_id, payload.permissions)


@router.post('/plugins/{plugin_id}/disable', response_model=PluginRead)
async def disable_plugin(plugin_id: str, session: SessionDep, container: ContainerDep) -> PluginRead:
    """
    Stop running it; the grants are kept.
    """

    return await registry(session, container).disable(plugin_id)


@router.patch('/plugins/{plugin_id}', response_model=PluginRead)
async def update_plugin(plugin_id: str, payload: PluginUpdate, session: SessionDep, container: ContainerDep) -> PluginRead:
    """
    Pin it to its version, or allow updates.
    """

    return await registry(session, container).pin(plugin_id, payload.pinned)


@router.delete('/plugins/{plugin_id}', status_code=status.HTTP_204_NO_CONTENT)
async def uninstall_plugin(plugin_id: str, session: SessionDep, container: ContainerDep) -> Response:
    """
    Remove it and its files.
    """

    await registry(session, container).uninstall(plugin_id)

    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get('/flows/{flow_id}/body/{part}/render', response_model=PluginRenderRead)
async def render_body(
    flow_id:   int,
    part:      BodyPart,
    exports:   BodyExports,
    session:   SessionDep,
    container: ContainerDep,
    plugin:    str = Query(max_length=60),
    renderer:  str = Query(max_length=40),
    reveal:    Optional[bool] = None,
) -> PluginRenderRead:
    """
    Show a body with a plugin renderer, as plain text.

    The body leaves Phantom for the plugin, so the export redaction policy
    applies exactly as for a download: credentials are masked by default
    (in the headers too), `reveal` records the user's choice when the
    policy asks.
    """

    body, masked = await exports.download(flow_id, part, True, reveal)
    flow = await ProxyService(session, container.bus).owned(flow_id)
    headers = [(str(name), str(value)) for name, value in (getattr(flow, f'{part}_headers') or [])]
    headers = redact_headers(headers) if masked else headers
    media_type = body.media_type.split(';', 1)[0].strip().lower()

    text = await PluginCalls(session, container.settings.PLUGINS_DIR).render(plugin, renderer, media_type, body.data, [list(pair) for pair in headers], masked)

    return PluginRenderRead(text=text, masked=masked)
