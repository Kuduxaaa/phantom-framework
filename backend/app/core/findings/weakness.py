"""
Plain words for the weaknesses Phantom's own signatures detect: what a
finding is called, what it means for the application and how to fix it.

A signature describes how it looks for something; a finding describes
what is wrong. Several signatures can prove one weakness in one place, so
the words belong to the weakness and read the same whichever signature
matched first. Signatures a user writes keep their own words.
"""

from dataclasses import dataclass
from typing import Dict, Optional


@dataclass(frozen=True)
class Weakness:
    """
    Attributes:
        name: What the finding is called, before its place.
        meaning: What is wrong and what it allows.
        fix: How to fix it.
    """

    name:    str
    meaning: str
    fix:     str


INJECTED = 'Validate the value against what the page expects as well, but do not rely on that alone.'

WEAKNESSES: Dict[str, Weakness] = {
    'CWE-22': Weakness(
        'Local file read',
        'A value from the request chooses which file the server opens, so a crafted path returns files from outside the intended folder, such as configuration and credentials.',
        'Do not build file paths from request data. Look the file up by an identifier in a fixed list, or resolve the full path and refuse anything outside the intended folder.',
    ),
    'CWE-78': Weakness(
        'Command injection',
        'A value from the request reaches a system command, so whoever sends it can run commands on the server.',
        f'Call the program or a library directly with a list of arguments, never through a shell with a joined string. {INJECTED}',
    ),
    'CWE-79': Weakness(
        'Reflected cross-site scripting',
        'The page puts a value from the request into its HTML without encoding it. A link prepared by an attacker can run script in the browser of whoever opens it, with that person\'s session.',
        'Encode every value for the place it is written to (HTML text, attribute, script, URL); a template engine with automatic escaping does this. Add a Content-Security-Policy as a second line of defence.',
    ),
    'CWE-89': Weakness(
        'SQL injection',
        'A value from the request becomes part of a SQL statement: the injected text changed how the database answered. Depending on the statement and the database account, this can expose or change stored data.',
        'Use parameterised queries for values. Names that cannot be parameters, such as a column to sort by, must come from a fixed list. Do not send database errors to the client.',
    ),
    'CWE-93': Weakness(
        'Header injection',
        'Line breaks in a value from the request reach the response headers, so a prepared link can add headers or cookies of the attacker\'s choosing.',
        'Remove or refuse carriage returns and line feeds in any value written to a header, and set headers through the framework.',
    ),
    'CWE-113': Weakness(
        'Header injection',
        'Line breaks in a value from the request reach the response headers, so a prepared link can add headers or cookies of the attacker\'s choosing, or split the response.',
        'Remove or refuse carriage returns and line feeds in any value written to a header, and set headers through the framework.',
    ),
    'CWE-200': Weakness(
        'Credentials or secrets in a response',
        'The response contains text that looks like a key, password or token. Anyone who can load the address can read it.',
        'Remove the secret from the response, replace it with a new one, and check where the old one was used.',
    ),
    'CWE-209': Weakness(
        'Detailed error message',
        'The response shows an internal error. It tells an attacker about the software, its paths or its queries, and often marks a place where input is handled badly.',
        'Show a general error page, keep the details in the server log, and fix the cause of the error.',
    ),
    'CWE-538': Weakness(
        'Sensitive file exposed',
        'A file that was not meant to be reachable is served, such as a version-control config or an environment file. It can disclose source, credentials or configuration.',
        'Block the path at the server, keep such files out of the web root, and rotate any secret the file held.',
    ),
    'CWE-548': Weakness(
        'Directory listing enabled',
        'The server returns a generated index of a directory, so files that are not linked anywhere can be found and read.',
        'Turn off automatic directory indexes, and serve an index file or a 403 instead.',
    ),
    'CWE-601': Weakness(
        'Open redirect',
        'The address to redirect to comes from the request, so a link to this site can lead to a site of the attacker\'s choosing.',
        'Redirect only to relative paths or to addresses from a fixed list.',
    ),
    'CWE-611': Weakness(
        'XML external entity injection',
        'The XML parser follows external entities in a document sent to it, which can read files from the server or make it send requests.',
        'Turn off document type definitions and external entities in the XML parser.',
    ),
    'CWE-644': Weakness(
        'Host header injection',
        'The response repeats the Host header of the request. Links built from it, such as a password reset link, can point to a site of the attacker\'s choosing.',
        'Build links from a configured address, and refuse requests whose Host is not one the application serves.',
    ),
    'CWE-863': Weakness(
        'Access restriction bypass',
        'A page that answers 403 can be read by changing the path or the headers of the request, so the restriction protects only one way of asking.',
        'Decide access in the application, on the normalised path and the signed-in account. Ignore client headers that claim another path or address.',
    ),
    'CWE-918': Weakness(
        'Server-side request forgery',
        'The server fetches an address taken from the request, so it can be made to reach internal services or cloud metadata.',
        'Allow only the hosts the feature needs, resolve and check the address before connecting, and refuse private and link-local networks, also after a redirect.',
    ),
    'CWE-942': Weakness(
        'Permissive cross-origin policy',
        'The server reflects a foreign origin in its CORS headers while allowing credentials, so a site the victim visits can read their authenticated responses.',
        'Reflect only origins from a fixed list, and never return allow-credentials together with a reflected or wildcard origin.',
    ),
    'CWE-1336': Weakness(
        'Template injection',
        'A value from the request is evaluated by the server\'s template engine, which often leads to running code on the server.',
        'Never build templates from request data; pass the value to a fixed template as a variable.',
    ),
}


def weakness_of(cwe_id: Optional[str]) -> Optional[Weakness]:
    """
    The words for a CWE, or None when there are none.
    """

    return WEAKNESSES.get(str(cwe_id or '').strip().upper())
