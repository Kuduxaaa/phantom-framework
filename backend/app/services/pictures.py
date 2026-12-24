"""
Pictures Phantom keeps for programs and workspace (`docs/guides/programs.md`,
`docs/guides/workspace.md`).

A picture is a PNG, JPEG, WebP or GIF of at most `MAX_BYTES`, recognised
from its bytes, not from what the sender claims. A program's picture is
the address its platform gives; Phantom downloads it over HTTPS
(following at most `MAX_REDIRECTS` redirects, never to plain HTTP) and
serves it itself, so the interface never loads anything from the
platform.
"""

from typing import Optional
from urllib.parse import urlsplit

import httpx

from sqlalchemy import ColumnElement, func, or_

from app.core.exceptions import InvalidValueError, ServiceUnavailableError
from app.models.bounty import BountyProgram


MAX_BYTES = 256 * 1024

MAX_REDIRECTS = 3

FETCH_SECONDS = 10.0

SIGNATURES = (
    (b'\x89PNG\r\n\x1a\n', 'image/png'),
    (b'\xff\xd8\xff', 'image/jpeg'),
    (b'GIF87a', 'image/gif'),
    (b'GIF89a', 'image/gif'),
)


def image_type(data: bytes) -> Optional[str]:
    """
    The image type the bytes start with, None when not an accepted one.
    """

    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'image/webp'

    return next((mime for magic, mime in SIGNATURES if data.startswith(magic)), None)


def checked(data: bytes) -> str:
    """
    Raises:
        InvalidValueError: Too large, empty, or not an accepted image.
    """

    if not data:
        raise InvalidValueError('The picture is empty')

    if len(data) > MAX_BYTES:
        raise InvalidValueError(f'The picture is larger than {MAX_BYTES // 1024} KB', details={'limit': MAX_BYTES})

    mime = image_type(data)

    if mime is None:
        raise InvalidValueError('The picture must be a PNG, JPEG, WebP or GIF image')

    return mime


PICTURE_KEYS = ('profile_picture', 'logo_url', 'logoUrl', 'logo')


def program_picture(program: BountyProgram) -> Optional[str]:
    """
    The picture address the platform gave for a program, if any.
    """

    raw = program.raw or {}

    for key in PICTURE_KEYS:
        value = raw.get(key)

        if isinstance(value, str) and value.startswith('https://'):
            return value

    return None


def has_picture_column() -> ColumnElement[bool]:
    """
    `program_picture(...) is not None` as SQL, for listings that leave
    the raw fields unloaded.
    """

    return or_(*(func.coalesce(BountyProgram.raw[key].as_string(), '').like('https://%') for key in PICTURE_KEYS))


async def download(url: str, transport: Optional[httpx.AsyncBaseTransport] = None) -> bytes:
    """
    The picture's bytes, read over HTTPS only and cut off past the limit.

    Raises:
        InvalidValueError: Not HTTPS, a redirect to elsewhere than HTTPS,
            too many redirects, or too large.
        ServiceUnavailableError: The platform did not answer with it.
    """

    async with httpx.AsyncClient(transport=transport, timeout=FETCH_SECONDS, follow_redirects=False) as client:
        for _ in range(MAX_REDIRECTS + 1):
            if urlsplit(url).scheme != 'https':
                raise InvalidValueError('The program picture is not served over HTTPS')

            try:
                async with client.stream('GET', url, headers={'Accept': 'image/*'}) as response:
                    if response.is_redirect and response.headers.get('location'):
                        url = str(response.url.join(response.headers['location']))
                        continue

                    if response.status_code != 200:
                        raise ServiceUnavailableError(f'The platform answered {response.status_code} for the program picture')

                    body = bytearray()

                    async for chunk in response.aiter_bytes():
                        body.extend(chunk)

                        if len(body) > MAX_BYTES:
                            raise InvalidValueError(f'The program picture is larger than {MAX_BYTES // 1024} KB')

                    return bytes(body)

            except httpx.HTTPError as error:
                raise ServiceUnavailableError(f'The program picture could not be read: {type(error).__name__}') from None

    raise InvalidValueError('The program picture redirects too often')
