"""
What a page driven by an agent may send
(`docs/guides/research-browser.md`).

Every request of the page passes `decide`. Pages may load their images,
scripts and styles from anywhere, or nothing would render. They may not
navigate outside the workspace's scope, and a request that can change data
(anything but GET, HEAD and OPTIONS) leaves only while the user has
allowed it, and never to a host outside the scope. A GraphQL query is a
read sent as POST, so it passes; a mutation does not. Pure functions.
"""

import json
import re

from dataclasses import dataclass
from typing import Any, Dict, Optional
from urllib.parse import unquote, urlsplit

from app.core.scope import ScopePolicy


READS = frozenset({'GET', 'HEAD', 'OPTIONS'})

LOCAL_SCHEMES = frozenset({'data', 'blob', 'about'})

RISKY = re.compile(
    r'\b(delet\w*|remov\w*|destroy\w*|eras\w*|wipe|pay|payment|buy|purchas\w*|place[ _-]?order|checkout|order[ _-]?now|transfer\w*|withdraw\w*|deposit|send|submit|publish|'
    r'confirm|approve|unsubscribe|deactivat\w*|close[ _-]?account|cancel[ _-]?(subscription|order|account)|revoke|reset|log[ _-]?out|sign[ _-]?out)\b', re.I,
)

HELD = 'changes data; it waits for the user\'s approval'


@dataclass(frozen=True)
class Verdict:
    """
    Attributes:
        allowed: Send it.
        reason: Why not.
        held: It would pass once the user approves.
    """

    allowed: bool
    reason:  Optional[str] = None
    held:    bool = False


PASS = Verdict(True)


def graphql_read(body: Optional[str]) -> bool:
    """
    Whether a POST body is one or more GraphQL queries and nothing else.
    """

    if not body or len(body) > 200_000:
        return False

    try:
        data = json.loads(body)

    except ValueError:
        return False

    operations = data if isinstance(data, list) else [data]

    if not operations:
        return False

    for item in operations:
        query = item.get('query') if isinstance(item, dict) else None

        if not isinstance(query, str) or not query.strip():
            return False

        plain = re.sub(r'"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|#[^\n]*', ' ', query)

        if re.search(r'\b(mutation|subscription)\b', plain) or not re.match(r'\s*(query\b|\{|fragment\b)', plain):
            return False

    return True


def decide(policy: ScopePolicy, method: str, url: str, kind: str, body: Optional[str], changes: bool, main_frame: bool = True) -> Verdict:
    """
    Whether a page's request may leave.

    Args:
        policy: The workspace's scope.
        kind: DevTools resource type (`Document`, `XHR`, `Script`…).
        body: Request body, when known.
        changes: The user allowed changes for this step.
        main_frame: The request navigates the tab itself, not a frame.
    """

    scheme = urlsplit(url).scheme.lower()

    if scheme in LOCAL_SCHEMES:
        return PASS

    if scheme not in ('http', 'https'):
        return Verdict(False, f'{scheme}: addresses are not opened')

    inside = policy.allows(url)

    if kind == 'Document' and main_frame and not inside:
        return Verdict(False, 'the address is outside the workspace\'s scope')

    if method.upper() in READS:
        return PASS

    if not inside:
        return Verdict(False, 'sends data to a host outside the workspace\'s scope')

    if changes or (method.upper() == 'POST' and graphql_read(body)):
        return PASS

    return Verdict(False, HELD, held=True)


def risk_of(described: Dict[str, Any], key: Optional[str] = None) -> Optional[str]:
    """
    Why acting on an element needs the user's approval, or None: it
    submits a form that changes data, or its words or address say it
    deletes, pays, sends or signs out.
    """

    name = described.get('name') or ''
    posts = (described.get('method') or 'GET') not in READS

    if posts and (described.get('submits') or key == 'Enter'):
        return f'submits a form to {urlsplit(described.get("action") or "").path or "/"}'

    word = RISKY.search(name)

    if word and key is None:
        return f'"{name[:80]}" may change data'

    href = described.get('href')

    if href and key is None:
        parts = urlsplit(href)
        word = RISKY.search(unquote(f'{parts.path} {parts.query}').replace('/', ' ').replace('_', ' '))

        if word:
            return f'the link opens {parts.path[:120]}, which may change data'

    return None


def ran_payload(url: str, messages: list) -> Optional[str]:
    """
    The dialog that shows code from the address ran: its text appears in
    the address that was opened. A dialog the site opens on its own does
    not prove anything.
    """

    seen = unquote(unquote(url))

    return next((message for message in messages if message.strip() and message.strip() in seen), None)
