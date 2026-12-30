"""
The plugin manifest, `phantom-plugin.json` (`docs/plugins/manifest.md`).

A manifest is untrusted input: every field is checked here before
anything else reads the package. A plugin declares what it contributes
(report formats, importers, body renderers) and the permissions those
contributions need; each kind of contribution requires its permission,
so a plugin cannot contribute something it did not ask the user for, and
a permission nothing uses is refused.
"""

import re

from enum import Enum
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


SDK_VERSION = 1

PLUGIN_ID = re.compile(r'^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z')
SEMVER = re.compile(r'^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\Z')
HANDLER = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,63}\Z')
ENTRY = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,63}\.py\Z')
EXTENSION = re.compile(r'^[a-z0-9]{1,10}\Z')
MEDIA_TYPE = re.compile(r'^[a-z0-9.+-]+/[a-z0-9.+*-]+\Z')


class Permission(str, Enum):
    """
    What a plugin may receive or produce.

    REPORTS_READ: receives report documents to render (masked under the
        export policy, exactly like a download).
    FLOWS_IMPORT: turns files the user picks into HTTP history, through
        the same checks as a HAR import.
    BODIES_READ: receives message bodies to show them another way (masked
        unless the user revealed them).
    FINDINGS_SEND: prepares the requests that send reviewed tickets to a
        service the user configures; Phantom adds the credential and
        sends them.
    """

    REPORTS_READ = 'reports.read'
    FLOWS_IMPORT = 'flows.import'
    BODIES_READ = 'bodies.read'
    FINDINGS_SEND = 'findings.send'


DESCRIPTIONS = {
    Permission.REPORTS_READ: 'Read reports you export with it, masked by your export policy',
    Permission.FLOWS_IMPORT: 'Turn files you import with it into HTTP history',
    Permission.BODIES_READ: 'Read message bodies you open with it, masked unless you reveal them',
    Permission.FINDINGS_SEND: 'Prepare tickets you send with it to a service you configure; Phantom adds your credential and sends them',
}


class Strict(BaseModel):
    """
    Unknown fields are refused, so a typo never silently does nothing.
    """

    model_config = ConfigDict(extra='forbid', frozen=True)


class Contribution(Strict):
    """
    One thing a plugin adds; `handler` is a function in the entry module.
    """

    id: str = Field(min_length=1, max_length=40)
    label: str = Field(min_length=1, max_length=60)
    handler: str

    @field_validator('id')
    @classmethod
    def check_id(cls, value: str) -> str:
        if not PLUGIN_ID.match(value):
            raise ValueError('use lowercase letters, digits and single hyphens')

        return value

    @field_validator('handler')
    @classmethod
    def check_handler(cls, value: str) -> str:
        if not HANDLER.match(value) or value.startswith('_'):
            raise ValueError('a public function name in the entry module')

        return value


class ReportFormat(Contribution):
    """
    A report export format: the handler gets the report document and
    returns the file.
    """

    extension: str
    media_type: str

    @field_validator('extension')
    @classmethod
    def check_extension(cls, value: str) -> str:
        if not EXTENSION.match(value):
            raise ValueError('1 to 10 lowercase letters or digits, without the dot')

        return value

    @field_validator('media_type')
    @classmethod
    def check_media_type(cls, value: str) -> str:
        if not MEDIA_TYPE.match(value) or value.startswith(('text/html', 'image/svg')):
            raise ValueError('a media type; HTML and SVG are not allowed, since a download must never run script')

        return value


class Importer(Contribution):
    """
    An importer: the handler gets a file and returns HAR entries.
    """

    extensions: List[str] = Field(min_length=1, max_length=8)

    @field_validator('extensions')
    @classmethod
    def check_extensions(cls, value: List[str]) -> List[str]:
        if any(not EXTENSION.match(item) for item in value):
            raise ValueError('file extensions without the dot')

        return value


class Renderer(Contribution):
    """
    A body renderer: the handler gets a body and returns plain text.
    """

    media_types: List[str] = Field(min_length=1, max_length=16)

    @field_validator('media_types')
    @classmethod
    def check_media_types(cls, value: List[str]) -> List[str]:
        if any(not MEDIA_TYPE.match(item) for item in value):
            raise ValueError('media types such as application/json or application/*')

        return value


class ServiceAdapter(Contribution):
    """
    A service adapter: `handler` builds the request for a reviewed
    ticket, `parse` reads the issue from the answer. `auth` is how
    Phantom adds the user's credential: `bearer`, `token`, `basic`
    (account and token) or `header` (the token in `auth_header`).
    """

    parse: str
    auth: Literal['bearer', 'token', 'basic', 'header'] = 'bearer'
    auth_header: Optional[str] = Field(default=None, max_length=64)

    @field_validator('parse')
    @classmethod
    def check_parse(cls, value: str) -> str:
        if not HANDLER.match(value) or value.startswith('_'):
            raise ValueError('a public function name in the entry module')

        return value

    @model_validator(mode='after')
    def check_header(self) -> 'ServiceAdapter':
        if self.auth == 'header' and not (self.auth_header and re.match(r'^[A-Za-z0-9][A-Za-z0-9-]{0,63}$', self.auth_header)):
            raise ValueError('auth "header" needs auth_header, a header name such as X-Api-Key')

        if self.auth_header and self.auth_header.lower() in ('cookie', 'host', 'content-length', 'proxy-authorization'):
            raise ValueError('auth_header cannot be that header')

        return self


class Contributes(Strict):
    """
    Everything a plugin adds, by kind.
    """

    report_formats: List[ReportFormat] = Field(default_factory=list, max_length=16)
    importers: List[Importer] = Field(default_factory=list, max_length=16)
    renderers: List[Renderer] = Field(default_factory=list, max_length=16)
    service_adapters: List[ServiceAdapter] = Field(default_factory=list, max_length=8)


REQUIRED = {
    'report_formats': Permission.REPORTS_READ,
    'importers': Permission.FLOWS_IMPORT,
    'renderers': Permission.BODIES_READ,
    'service_adapters': Permission.FINDINGS_SEND,
}


class Manifest(Strict):
    """
    `phantom-plugin.json`.
    """

    sdk: int
    id: str = Field(min_length=2, max_length=60)
    name: str = Field(min_length=1, max_length=80)
    version: str
    description: str = Field(default='', max_length=500)
    author: str = Field(default='', max_length=120)
    license: str = Field(default='', max_length=60)
    homepage: Optional[str] = Field(default=None, max_length=300)
    entry: str = 'plugin.py'
    permissions: List[Permission] = Field(default_factory=list)
    contributes: Contributes

    @field_validator('sdk')
    @classmethod
    def check_sdk(cls, value: int) -> int:
        if value != SDK_VERSION:
            raise ValueError(f'this Phantom runs SDK {SDK_VERSION} plugins')

        return value

    @field_validator('id')
    @classmethod
    def check_id(cls, value: str) -> str:
        if not PLUGIN_ID.match(value):
            raise ValueError('use lowercase letters, digits and single hyphens')

        return value

    @field_validator('version')
    @classmethod
    def check_version(cls, value: str) -> str:
        if not SEMVER.match(value):
            raise ValueError('MAJOR.MINOR.PATCH, for example 1.0.0')

        return value

    @field_validator('homepage')
    @classmethod
    def check_homepage(cls, value: Optional[str]) -> Optional[str]:
        if value and not value.startswith('https://'):
            raise ValueError('an https:// address')

        return value

    @field_validator('entry')
    @classmethod
    def check_entry(cls, value: str) -> str:
        if not ENTRY.match(value):
            raise ValueError('a Python file at the top of the package, such as plugin.py')

        return value

    @model_validator(mode='after')
    def check_contributions(self) -> 'Manifest':
        """
        Each contribution kind needs its permission, ids are unique per
        kind, and a plugin contributes something.
        """

        if len(set(self.permissions)) != len(self.permissions):
            raise ValueError('a permission is listed twice')

        total = 0

        for kind, permission in REQUIRED.items():
            items = getattr(self.contributes, kind)
            total += len(items)

            if items and permission not in self.permissions:
                raise ValueError(f'{kind} need the {permission.value} permission')

            if len({item.id for item in items}) != len(items):
                raise ValueError(f'two {kind} share an id')

        if not total:
            raise ValueError('the plugin contributes nothing')

        for kind, permission in REQUIRED.items():
            if permission in self.permissions and not getattr(self.contributes, kind):
                raise ValueError(f'{permission.value} is asked for but nothing uses it')

        return self


def version_key(version: str) -> tuple:
    """
    A version as a comparable tuple.
    """

    return tuple(int(part) for part in version.split('.'))
