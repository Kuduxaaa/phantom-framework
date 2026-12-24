"""
Request body limits: a declared length over the limit is refused before
anything is read, a body without one is refused as soon as it passes the
limit, file routes take their own larger limit, and ordinary requests are
untouched.
"""

from pathlib import Path


from app.api.body_limit import BodyLimitMiddleware
from app.config import Settings
from tests.files_support import files_url
from tests.test_proxy_settings import build_client, free_port


def limited(tmp_path: Path, **overrides) -> Settings:
    return Settings(
        DATABASE_URL       = f'sqlite+aiosqlite:///{(tmp_path / "limits.db").as_posix()}',
        PROXY_PORT         = free_port(),
        PROXY_CA_DIR       = tmp_path / 'ca',
        CONFIG_KEY_FILE    = tmp_path / 'config.key',
        FILES_DIR          = tmp_path / 'files',
        API_MAX_BODY_BYTES = 4096,
        FILES_MAX_BYTES    = 64 * 1024,
        **overrides,
    )


def test_large_bodies_are_refused_with_the_standard_error(tmp_path: Path) -> None:
    with build_client(limited(tmp_path)) as client:
        client.patch('/api/v1/workspace', json={'name': 'Lab', 'target_domain': '127.0.0.1'})
        big = client.post('/api/v1/targets', json={'identifier': '127.0.0.1', 'notes': 'x' * 10_000})

        def chunks():
            for _ in range(10):
                yield b'x' * 1024

        streamed = client.post('/api/v1/targets', content=chunks(), headers={'Content-Type': 'application/json'})
        upload = client.post(f'{files_url()}/upload', params={'name': 'dump.bin'}, content=b'\x00' * 20_000)
        small = client.post('/api/v1/targets', json={'identifier': '127.0.0.1'})

    assert big.status_code == 413 and big.json()['error'] == {'code': 'too_large', 'message': 'The request body is larger than 4,096 bytes', 'details': {'limit': 4096}}
    assert streamed.status_code == 413
    assert upload.status_code == 201, upload.text
    assert small.status_code == 201


def test_routes_choose_their_limit() -> None:
    middleware = BodyLimitMiddleware(None, default=10, routes=(('POST', r'/api/v1/files(/upload)?', 100),))

    assert middleware.limit_for('POST', '/api/v1/files/upload') == 100
    assert middleware.limit_for('POST', '/api/v1/files') == 100
    assert middleware.limit_for('PUT', '/api/v1/files/upload') == 10
    assert middleware.limit_for('POST', '/api/v1/files/7/duplicate') == 10
