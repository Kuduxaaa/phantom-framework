"""
Injection point expansion.

Fuzzing templates ship with generic parameter paths such as `/?id={{payload}}`.
When the crawler discovers real parameters on the target, those paths are
appended to every payload-driven request so templates test the target's own
inputs. Used by the signature engine.
"""

from typing import Any, Dict, Iterable, List
from urllib.parse import urlsplit


def uses_param_injection(paths: Iterable[str]) -> bool:
    """
    Check whether any request path injects into a query parameter.

    Args:
        paths: Request path templates.

    Returns:
        True if a path contains a `?name={{...}}` placeholder.
    """

    return any('?' in path and '={{' in path for path in paths)


def expand_injection_paths(signature: Dict[str, Any], injection_paths: List[str], base_url: str = '') -> Dict[str, Any]:
    """
    Append discovered injection paths to payload-driven requests.

    The signature dictionary is modified in place. Template paths are joined
    to the address a scan starts from, while discovered ones are whole paths
    of the site, so they are tied to its root when the scan starts deeper.

    Args:
        signature: Normalized signature definition.
        injection_paths: Paths like `/search?q={{payload}}` from the crawler.
        base_url: Address the scan starts from.

    Returns:
        The same signature dictionary.
    """

    if not injection_paths:
        return signature

    if urlsplit(base_url).path.strip('/'):
        injection_paths = ['{{RootURL}}' + path for path in injection_paths]

    for request in signature.get('requests', []):
        paths = request.get('path') or []

        if not request.get('payloads') or not uses_param_injection(paths):
            continue

        existing = set(paths)
        request['path'] = paths + [path for path in injection_paths if path not in existing]

    return signature
