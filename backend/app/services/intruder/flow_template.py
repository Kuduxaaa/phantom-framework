"""
Templates built from requests in history ("Send to Intruder").

The flow's request is written as HTTP/1.1 text (pseudo-headers dropped),
escaped so a `§` in it stays literal, and optionally marked with the
suggested positions. A body that is not UTF-8 text, or that the capture
cut short, cannot be a template.
"""

from dataclasses import dataclass
from typing import List

from app.core.exact_h2 import HTTP2
from app.core.exceptions import InvalidValueError
from app.core.intruder import escape, mark, suggest
from app.models import ProxyFlow


@dataclass(frozen=True)
class FlowTemplate:
    """
    A template and endpoint taken from a flow.

    Attributes:
        scheme: Flow scheme.
        host: Flow host.
        port: Flow port.
        template: Marked template.
        name: Default attack name.
    """

    scheme:   str
    host:     str
    port:     int
    template: str
    name:     str


def request_text(flow: ProxyFlow, own_version: bool = False) -> str:
    """
    A flow's request as text, HTTP/1.1 unless asked otherwise.

    Args:
        flow: History flow.
        own_version: Keep HTTP/2 when the flow was captured over it.

    Raises:
        InvalidValueError: The body is truncated or not UTF-8 text.
    """

    if flow.request_truncated:
        raise InvalidValueError('The request body of this flow was cut by the capture limit', details={'flow_id': flow.id})

    try:
        body = (flow.request_body or b'').decode('utf-8')

    except UnicodeDecodeError as error:
        raise InvalidValueError('The request body of this flow is not UTF-8 text', details={'flow_id': flow.id}) from error

    target = flow.path + (f'?{flow.query}' if flow.query else '')
    version = HTTP2 if own_version and flow.http_version == HTTP2 else 'HTTP/1.1'
    lines: List[str] = [f'{flow.method} {target} {version}']
    lines.extend(f'{name}: {value}' for name, value in flow.request_headers or [] if not name.startswith(':'))

    return '\r\n'.join(lines) + '\r\n\r\n' + body


def template_version(template: str) -> str:
    """
    The protocol version a template's requests are sent with.
    """

    line = template.lstrip('\r\n').split('\n', 1)[0].rstrip()

    return HTTP2 if line.endswith(f' {HTTP2}') else 'HTTP/1.1'


def flow_template(flow: ProxyFlow, auto_mark: bool) -> FlowTemplate:
    """
    Build a template from a flow.

    Args:
        flow: History flow.
        auto_mark: Mark the suggested positions.

    Returns:
        FlowTemplate.
    """

    text = request_text(flow)

    if auto_mark:
        template = mark(text, [(item.start, item.end) for item in suggest(text)])

    else:
        template = escape(text)

    return FlowTemplate(
        scheme   = flow.scheme,
        host     = flow.host,
        port     = flow.port,
        template = template,
        name     = f'{flow.method} {flow.host}{flow.path}'[:255],
    )
