"""
Helpers shared by the workspace file tests: file calls over the REST API,
the storage of the test application, sample contents and applications
with small limits.
"""

import asyncio
import hashlib

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings
from app.core.files import LocalStorage
from app.database import build_engine
from app.main import create_app
from tests.annotations_support import workspace_url
from tests.conftest import _create_schema, free_port


PNG = b'\x89PNG\r\n\x1a\n' + b'\x00\x00\x00\rIHDR' + bytes(range(64))

ELF = b'\x7fELF\x02\x01\x01\x00' + bytes(200)

PE = b'MZ\x90\x00\x03\x00\x00\x00' + bytes(200)

ZIP = b'PK\x03\x04' + bytes(60)

HTML = b'<!doctype html><html><body><script>alert(document.cookie)</script></body></html>'


def files_url() -> str:
    """
    The file routes of a workspace.
    """

    return f'{workspace_url()}/files'


def upload(client: TestClient, name: Optional[str], data: bytes, status: int = 201, **params: Any) -> Dict[str, Any]:
    """
    Upload raw bytes as a file.
    """

    query = {'name': name, **params} if name is not None else params
    response = client.post(f'{files_url()}/upload', params=query, content=data, headers={'Content-Type': 'application/octet-stream'})

    assert response.status_code == status, response.text

    return response.json()


def create(client: TestClient, status: int = 201, **fields: Any) -> Dict[str, Any]:
    """
    Create a text file.
    """

    response = client.post(files_url(), json=fields)

    assert response.status_code == status, response.text

    return response.json()


def patch(client: TestClient, file_id: int, status: int = 200, **fields: Any) -> Dict[str, Any]:
    """
    Change a file's metadata.
    """

    response = client.patch(f'{files_url()}/{file_id}', json=fields)

    assert response.status_code == status, response.text

    return response.json()


def get(client: TestClient, file_id: int, suffix: str = '', status: int = 200, **params: Any) -> Any:
    """
    GET a file route and decode its JSON.
    """

    response = client.get(f'{files_url()}/{file_id}{suffix}', params=params)

    assert response.status_code == status, response.text

    return response.json()


def post(client: TestClient, file_id: int, suffix: str, status: int = 200, **fields: Any) -> Any:
    """
    POST to a file route.
    """

    response = client.post(f'{files_url()}/{file_id}{suffix}', json=fields or None)

    assert response.status_code == status, response.text

    return response.json() if response.content else None


def write(client: TestClient, file_id: int, text: str, status: int = 200, **fields: Any) -> Dict[str, Any]:
    """
    Save new text.
    """

    response = client.put(f'{files_url()}/{file_id}/text', json={'text': text, **fields})

    assert response.status_code == status, response.text

    return response.json()


def listing(client: TestClient, **params: Any) -> List[str]:
    """
    Names of the first page of the file list.
    """

    response = client.get(files_url(), params=params)

    assert response.status_code == 200, response.text

    return [item['name'] for item in response.json()['items']]


def content(client: TestClient, file_id: int, **params: Any):
    """
    The download response of a file.
    """

    return client.get(f'{files_url()}/{file_id}/content', params=params)


def storage(client: TestClient) -> LocalStorage:
    """
    The storage of the test application.
    """

    return client.app.state.container.files.storage


def objects(client: TestClient, ) -> List[Path]:
    """
    Stored contents of a workspace on disk.
    """

    root = storage(client).content_dir() / 'objects'

    return sorted(path for path in root.glob('*/*') if path.is_file()) if root.is_dir() else []


def sha(data: bytes) -> str:
    """
    Hex SHA-256 of bytes.
    """

    return hashlib.sha256(data).hexdigest()


def folder(client: TestClient, name: str, parent_id: Optional[int] = None) -> Dict[str, Any]:
    """
    Create a folder of the shared tree.
    """

    response = client.post(f'{workspace_url()}/notes/folders', json={'name': name, 'parent_id': parent_id})

    assert response.status_code == 201, response.text

    return response.json()


@contextmanager
def limited_client(tmp_path: Path, **limits: Any) -> Iterator[TestClient]:
    """
    A running application whose file limits are set for the test.
    """

    settings = Settings(
        DATABASE_URL    = f'sqlite+aiosqlite:///{(tmp_path / "limits.db").as_posix()}',
        PROXY_PORT      = free_port(),
        PROXY_CA_DIR    = tmp_path / 'ca',
        CONFIG_KEY_FILE = tmp_path / 'config.key',
        FILES_DIR       = tmp_path / 'files',
        **limits,
    )

    asyncio.run(_create_schema(settings.DATABASE_URL))

    engine = build_engine(settings.DATABASE_URL)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    with TestClient(create_app(settings, factory)) as test_client:
        yield test_client
