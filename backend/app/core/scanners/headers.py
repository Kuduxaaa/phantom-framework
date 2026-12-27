"""
Security-header and cookie-flag analysis: the scanner's own reading of
what a response declares about its own safety, needing no signature.

The checks look only at a response already fetched: security headers that
are absent or off (`Strict-Transport-Security`, `Content-Security-Policy`,
`X-Content-Type-Options`, a frame guard) and cookies set without the
`Secure`, `HttpOnly` or `SameSite` flags. Nothing is sent to find them, so
the reading is a plain observation, not a probe.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit


HSTS = 'Add `Strict-Transport-Security` so browsers only ever reach this site over HTTPS, e.g. `max-age=31536000; includeSubDomains`.'
CSP = 'Add a `Content-Security-Policy` that names where scripts, styles and frames may come from; it limits what a cross-site scripting hole can do.'
NOSNIFF = 'Send `X-Content-Type-Options: nosniff` so the browser does not guess a response\'s type and run it as script.'
FRAME = 'Stop the page being framed by another site: send `X-Frame-Options: DENY` (or `SAMEORIGIN`) or a `frame-ancestors` rule in the Content-Security-Policy.'
COOKIE = 'Set the missing flags when the cookie is issued: `Secure` so it travels only over HTTPS, `HttpOnly` so script cannot read it, and `SameSite=Lax` or stricter so it is not sent on cross-site requests.'


def _cookie(raw: str) -> Dict[str, Any]:
    """
    A Set-Cookie line read into its name and the flags it carries.
    """

    parts = [piece.strip() for piece in raw.split(';') if piece.strip()]
    name = parts[0].split('=', 1)[0].strip() if parts else ''
    flags = {piece.split('=', 1)[0].strip().lower() for piece in parts[1:]}

    return {'name': name, 'flags': flags}


def _issue(key: str, title: str, severity: str, cwe: str, description: str, remediation: str, parameter: Optional[str] = None, evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        'key':         key,
        'title':       title,
        'severity':    severity,
        'cwe':         cwe,
        'parameter':   parameter,
        'description': description,
        'remediation': remediation,
        'evidence':    evidence or {},
    }


def assess(url: str, headers: Dict[str, str], set_cookies: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """
    Weaknesses a response declares in its own headers and cookies.

    Args:
        url: The address the response came from, for its scheme.
        headers: The response headers, by name.
        set_cookies: Every `Set-Cookie` line, kept apart.

    Returns:
        One record per weakness, each ready to report as a finding.
    """

    lower = {str(name).lower(): str(value) for name, value in (headers or {}).items()}
    https = urlsplit(url).scheme == 'https'
    csp = lower.get('content-security-policy', '')
    content_type = lower.get('content-type', '')
    renders = 'html' in content_type.lower() or not content_type
    issues: List[Dict[str, Any]] = []

    if https and 'strict-transport-security' not in lower:
        issues.append(_issue('hsts', 'No HTTP Strict Transport Security', 'low', 'CWE-319', 'The site answers over HTTPS but sends no `Strict-Transport-Security` header, so a browser can still be steered to its plain-HTTP address, where the connection can be read or changed on the way.', HSTS))

    if renders and 'content-security-policy' not in lower:
        issues.append(_issue('csp', 'No Content Security Policy', 'low', 'CWE-693', 'The response sets no `Content-Security-Policy`, so the browser places no limit on where scripts may load from. A policy is the second line of defence that keeps a cross-site scripting hole from running foreign code.', CSP))

    if renders and lower.get('x-content-type-options', '').strip().lower() != 'nosniff':
        issues.append(_issue('nosniff', 'Content type is not pinned', 'low', 'CWE-693', 'The response does not send `X-Content-Type-Options: nosniff`, so a browser may guess a response\'s type and treat, say, an uploaded text file as script.', NOSNIFF))

    frame_options = {token.strip() for token in lower.get('x-frame-options', '').lower().split(',') if token.strip()}
    framed = bool(frame_options) and frame_options <= {'deny', 'sameorigin'}

    if renders and not framed and 'frame-ancestors' not in csp.lower():
        issues.append(_issue('clickjacking', 'The page can be framed by any site', 'low', 'CWE-1021', 'Nothing stops another site from loading this page in a hidden frame, so a visitor can be tricked into clicking it (clickjacking). No `X-Frame-Options: DENY` or `SAMEORIGIN` and no `frame-ancestors` rule is set — a value such as `ALLOWALL` or `ALLOW-FROM`, which current browsers ignore, does not protect the page.', FRAME))

    issues.extend(assess_cookies(url, set_cookies))

    return issues


def assess_cookies(url: str, set_cookies: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """
    Weaknesses in the cookies a response (or a set of responses) sets: a
    `Secure`, `HttpOnly` or `SameSite` flag that is missing. One record per
    cookie name, keyed so the same cookie seen on more than one response is
    reported once.

    Args:
        url: An address the cookies came from, for its scheme.
        set_cookies: Every `Set-Cookie` line, kept apart.

    Returns:
        One record per cookie that is missing a flag.
    """

    https = urlsplit(url).scheme == 'https'
    issues: List[Dict[str, Any]] = []

    for raw in set_cookies or []:
        cookie = _cookie(raw)

        if not cookie['name']:
            continue

        missing = [flag for flag, present in (('Secure', not https or 'secure' in cookie['flags']), ('HttpOnly', 'httponly' in cookie['flags']), ('SameSite', 'samesite' in cookie['flags'])) if not present]

        if not missing:
            continue

        listed = ' and '.join([', '.join(missing[:-1]), missing[-1]]) if len(missing) > 1 else missing[0]
        severity = 'medium' if ({'Secure', 'HttpOnly'} & set(missing)) else 'low'
        cwe = 'CWE-1004' if 'HttpOnly' in missing else ('CWE-614' if 'Secure' in missing else 'CWE-1275')
        issues.append(_issue(
            f'cookie:{cookie["name"]}',
            f'Cookie without {listed}: {cookie["name"]}',
            severity,
            cwe,
            f'The cookie `{cookie["name"]}` is set without {", ".join(missing)}. ' + (
                'Without `HttpOnly` a cross-site scripting hole can read it; ' if 'HttpOnly' in missing else '') + (
                'without `Secure` it can travel over plain HTTP; ' if 'Secure' in missing else '') + (
                'without `SameSite` it rides along on cross-site requests. ' if 'SameSite' in missing else '') + 'A session cookie without these is worth far more to an attacker.',
            COOKIE,
            parameter = cookie['name'],
            evidence = {'cookie': {'name': cookie['name'], 'missing': missing, 'flags': sorted(cookie['flags'])}},
        ))

    return issues
