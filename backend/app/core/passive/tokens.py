"""
JSON Web Tokens in recorded traffic: read, and tried offline against
well-known signing secrets.
"""

import base64
import hashlib
import hmac
import json
import re

from typing import Any, Dict, Iterable, List, Optional, Tuple


TOKEN = re.compile(r'(?<![A-Za-z0-9_\-.])(eyJ[A-Za-z0-9_\-]{8,2000}\.eyJ[A-Za-z0-9_\-]{2,6000}\.[A-Za-z0-9_\-]{0,1000})(?![A-Za-z0-9_\-])')

HASHES = {'HS256': hashlib.sha256, 'HS384': hashlib.sha384, 'HS512': hashlib.sha512}


def unpacked(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))


def parsed(token: str) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """
    A token's header and claims, or None when it is not one.
    """

    try:
        header, claims = (json.loads(unpacked(part)) for part in token.split('.')[:2])

    except (ValueError, UnicodeDecodeError):
        return None

    return (header, claims) if isinstance(header, dict) and isinstance(claims, dict) and 'alg' in header else None


def tokens_in(text: str) -> List[str]:
    return [token for token in dict.fromkeys(TOKEN.findall(text)) if parsed(token)][:20]


def signing_secret(token: str, secrets: Iterable[str]) -> Optional[str]:
    """
    The secret among `secrets` that signed an HMAC token, or None.
    """

    found = parsed(token)
    digest = HASHES.get(str(found[0].get('alg', '')).upper()) if found else None

    if digest is None:
        return None

    signed, _, signature = token.rpartition('.')

    try:
        wanted = unpacked(signature)

    except ValueError:
        return None

    return next((secret for secret in ['', *secrets] if hmac.compare_digest(hmac.new(secret.encode(), signed.encode(), digest).digest(), wanted)), None)


def masked(secret: str) -> str:
    """
    A found secret with enough left to recognise it.
    """

    return '(empty)' if not secret else f'{secret[0]}{"•" * max(3, len(secret) - 2)}{secret[-1] if len(secret) > 2 else ""}'
