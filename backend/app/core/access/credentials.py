"""
Whose request is it, and how does it look without its sign-in.

A request captured in one account's browser carries that account's
session. Before it is sent as somebody else every credential is taken
out: the `Cookie` header, the authorization headers and any header named
like a token, plus every header the saved accounts use to sign in. Only
the cookies of bot protection and load balancers stay, since a request
without them is answered by the protection and not by the application.

The owner is recognised by comparing credentials: an account matches when
every credential both sides name has the same value and at least one of
them is long enough to identify a session. Analytics cookies never
count, since two accounts used in one browser share them.
"""

import hashlib
import re

from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, TypeVar

from app.core.redaction import is_sensitive_header
from app.core.sessions.profile import HeaderPair, ProfileValues, matching_cookies, parse_cookie_header


PROTECTION_COOKIE = re.compile(r'^(cf_clearance|__cf_bm|_cfuvid|datadome|_abck|ak_bmsc|bm_\w+|incap_ses_.*|visid_incap_.*|awsalb.*|awselb.*|lang|locale|language)$', re.I)

TRACKING_COOKIE = re.compile(r'^(_ga.*|_gid|_gat.*|_gcl_.*|_fbp|_fbc|_hj.*|_uet.*|_clck|_clsk|ajs_.*|amplitude.*|mp_.*|optimizely.*|intercom-(id|device)-.*|__utm.*|_pk_.*)$', re.I)

SESSION_COOKIE = re.compile(r'(sess|sid\b|^sid|auth|token|jwt|login|remember|identity|\.aspxauth|connect\.|laravel|_id$)', re.I)

CONDITIONAL_HEADERS = frozenset({'if-none-match', 'if-modified-since', 'if-match', 'if-unmodified-since', 'if-range', 'range'})

TRANSFER_HEADERS = frozenset({'content-length', 'connection', 'proxy-connection', 'keep-alive', 'transfer-encoding', 'te', 'trailer', 'upgrade'})

IDENTIFYING_LENGTH = 8

Key = TypeVar('Key')


@dataclass(frozen=True)
class SignIn:
    """
    The credentials a request carries.

    Attributes:
        headers: Sign-in headers, by lower-case name.
        cookies: Cookies that may identify a session, by name.
    """

    headers: Mapping[str, str]
    cookies: Mapping[str, str]

    @property
    def empty(self) -> bool:
        """
        Whether the request carries nothing that could sign it in.
        """

        return not self.headers and not self.cookies


def is_credential_header(name: str, extra: Iterable[str] = ()) -> bool:
    """
    Whether a request header signs a request in.

    Args:
        name: Header name.
        extra: Lower-case names the saved accounts use.
    """

    return name.lower() == 'cookie' or is_sensitive_header(name) or name.lower() in extra


def credentials_of(headers: Sequence[HeaderPair]) -> SignIn:
    """
    The credentials of a captured request.
    """

    found: Dict[str, str] = {}
    cookies: Dict[str, str] = {}

    for name, value in headers:
        if name.lower() == 'cookie':
            cookies.update({key: item for key, item in parse_cookie_header(value) if item and not PROTECTION_COOKIE.match(key) and not TRACKING_COOKIE.match(key)})

        elif is_sensitive_header(name) and value and 'csrf' not in name.lower() and 'xsrf' not in name.lower():
            found[name.lower()] = value

    return SignIn(found, cookies)


def carries_credentials(headers: Sequence[HeaderPair]) -> bool:
    """
    Whether a captured request was signed in, as far as it shows.
    """

    return not credentials_of(headers).empty


def without_credentials(headers: Sequence[HeaderPair], extra: Iterable[str] = ()) -> List[HeaderPair]:
    """
    The headers of a request with its sign-in taken out.

    Args:
        headers: Captured header pairs.
        extra: Lower-case header names the saved accounts use.

    Returns:
        The other headers in order, with the cookies of bot protection.
    """

    names = frozenset(extra)
    kept: List[HeaderPair] = []

    for name, value in headers:
        if name.lower() == 'cookie':
            cookies = [f'{key}={item}' for key, item in parse_cookie_header(value) if PROTECTION_COOKIE.match(key)]

            if cookies:
                kept.append((name, '; '.join(cookies)))

        elif not is_credential_header(name, names):
            kept.append((name, value))

    return kept


def sendable(headers: Sequence[HeaderPair]) -> List[HeaderPair]:
    """
    Captured headers without those of the old connection and without
    conditions, which would be answered "not modified" instead of the
    data.
    """

    return [(name, value) for name, value in headers if name.lower() not in TRANSFER_HEADERS and name.lower() not in CONDITIONAL_HEADERS and not name.startswith(':')]


def applies(values: ProfileValues, host: str, path: str) -> bool:
    """
    Whether an account has anything to sign in with on this host.
    """

    return bool(values.headers) or bool(matching_cookies(values.cookies, host, path))


def matching_owner(sign_in: SignIn, accounts: Mapping[Key, ProfileValues], host: str, path: str) -> Optional[Key]:
    """
    The account a request was captured with, when exactly one matches.

    Args:
        sign_in: Credentials of the captured request.
        accounts: Saved accounts.
        host: Request host.
        path: Request path.

    Returns:
        The account's key, or None when none or several match.
    """

    matches = []

    for key, values in accounts.items():
        theirs = {name.lower(): value for name, value in values.headers if name.lower() != 'cookie'}
        jar = {cookie.name: cookie.value for cookie in matching_cookies(values.cookies, host, path)}

        for name, value in values.headers:
            if name.lower() == 'cookie':
                jar.update(parse_cookie_header(value))

        pairs = [(value, theirs[name]) for name, value in sign_in.headers.items() if name in theirs]
        pairs += [(value, jar[name]) for name, value in sign_in.cookies.items() if name in jar]

        if pairs and all(mine == other for mine, other in pairs) and any(len(mine) >= IDENTIFYING_LENGTH for mine, _other in pairs):
            matches.append(key)

    return matches[0] if len(matches) == 1 else None


def sign_in_key(sign_in: SignIn) -> Optional[Tuple[str, List[str]]]:
    """
    What tells one sign-in from another: the authorization headers, else
    the cookies named like a session, else every cookie.

    Returns:
        (digest, names it was taken from), or None without credentials.
    """

    parts = dict(sign_in.headers)

    if not parts:
        parts = {name: value for name, value in sign_in.cookies.items() if SESSION_COOKIE.search(name)} or dict(sign_in.cookies)

    if not parts:
        return None

    text = '\n'.join(f'{name}={parts[name]}' for name in sorted(parts))

    return hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()[:16], sorted(parts)
