"""
Injection point expansion.

Fuzzing templates ship with generic parameter paths such as `/?id={{payload}}`.
When the crawler discovers real parameters on the target, those paths are
appended to every payload-driven request so templates test the target's own
inputs. JSON request bodies seen in traffic are expanded the same way, so a
template written for query parameters also exercises an application's JSON
API. A check of the cross-origin policy is also asked at the API addresses
seen in traffic, where the policy matters. Used by the signature engine.
"""

import json

from typing import Any, Dict, Iterable, List
from urllib.parse import urlsplit


MAX_JSON_FIELDS = 15

MAX_JSON_REQUESTS = 120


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
    Point payload-driven requests at the parameters the crawler found.

    A fuzzing template ships with generic query-parameter guesses such as
    `/?id={{payload}}`. When the crawler has discovered the target's real
    parameters, those guesses are replaced with the discovered paths rather
    than added to them: a parameter that exists is among the discovered
    ones, so keeping the guesses would only send requests to addresses that
    are not there. With nothing discovered the guesses stand as a fallback.
    A path that injects somewhere other than a query parameter (into the
    path itself, say) is always kept.

    The signature dictionary is modified in place. Discovered paths are
    whole paths of the site, so they are tied to its root when the scan
    starts on an inner page.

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

        kept = [path for path in paths if '?' not in path or '={{' not in path]
        request['path'] = kept + [path for path in injection_paths if path not in kept]

    return signature


def is_policy_check(signature: Dict[str, Any]) -> bool:
    """
    Whether a signature checks the cross-origin policy (tag `cors`), which
    is set for a site and not for one address.
    """

    return 'cors' in [str(tag).lower() for tag in signature.get('tags') or []]


def expand_api_paths(signature: Dict[str, Any], addresses: List[str], base_url: str = '') -> Dict[str, Any]:
    """
    Ask a cross-origin check (tag `cors`) at the site's known API too: a
    page and a guessed path say nothing about the policy of an API that
    lives elsewhere. The signature is modified in place.

    Args:
        signature: Normalized signature definition.
        addresses: API paths, with their query.
        base_url: Address the scan starts from.

    Returns:
        The same signature dictionary.
    """

    if not is_policy_check(signature):
        return signature

    prefix = '{{RootURL}}' if urlsplit(base_url).path.strip('/') else ''

    for request in signature.get('requests', []):
        paths = request.get('path') or []

        if paths and not request.get('payloads') and str(request.get('method') or 'GET').upper() == 'GET':
            request['path'] = [*paths, *(prefix + address for address in addresses if address not in paths)]

    return signature


def expand_json_injection(signature: Dict[str, Any], points: List[Dict[str, Any]], base_url: str = '') -> Dict[str, Any]:
    """
    Add body-injection requests for the JSON endpoints seen in traffic.

    For every payload-driven request already in the signature and every
    discovered JSON request, one request is appended per injectable
    top-level field: the same method and path, with that field carrying
    the payload and the others their observed values, so a template
    written for query parameters also exercises an application's JSON
    request bodies. The matchers, payloads and attack kind are carried
    over from the request it extends. The signature is modified in place;
    with no points it is returned unchanged.

    Args:
        signature: Normalized signature definition.
        points: JSON requests `{method, path, body}`, the body a flat object.
        base_url: Address the scan starts from.

    Returns:
        The same signature dictionary.
    """

    if not points:
        return signature

    prefix = '{{RootURL}}' if urlsplit(base_url).path.strip('/') else ''
    appended: List[Dict[str, Any]] = []

    for request in signature.get('requests', []):
        if not request.get('payloads') or not uses_param_injection(request.get('path') or []):
            continue

        carried = {key: value for key, value in request.items() if key not in ('path', 'method', 'headers', 'body')}

        for point in points:
            body = point.get('body')

            if not isinstance(body, dict):
                continue

            names = [name for name, value in body.items() if isinstance(value, (str, int, float)) and not isinstance(value, bool)]

            for name in names[:MAX_JSON_FIELDS]:
                if len(appended) >= MAX_JSON_REQUESTS:
                    break

                appended.append({
                    **carried,
                    'method':  point.get('method') or 'POST',
                    'path':    [f'{prefix}{point["path"]}'],
                    'headers': {'Content-Type': 'application/json'},
                    'body':    json.dumps({**body, name: '{{payload}}'}),
                })

    signature.setdefault('requests', []).extend(appended)

    return signature
