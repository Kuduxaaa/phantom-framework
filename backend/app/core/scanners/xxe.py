"""
XML external-entity (XXE) analysis: the scanner's own inference that an XML
body is parsed with entity processing left on, needing no signature.

An XML request seen in the site's traffic is sent again with a document type
that declares an internal entity, and a text node replaced by a reference to
it followed by a tail. The entity holds the head of a unique marker and the
tail completes it, so the whole marker forms only where the reference is
resolved into the head next to the tail. When the answer carries the whole
marker, the parser resolved the entity: it processes the document type
declaration, which is what lets an external entity read a file or reach
another service. The entity is internal and holds only a marker, so the proof
is benign — nothing is read from the host — and an application that merely
echoes the request body cannot carry the whole marker: the head sits in the
declaration and the tail by the reference, never joined.
"""

import re
import secrets

from typing import Any, Dict, List, Optional, Tuple


ROOT = re.compile(r'<\s*([A-Za-z_][\w.\-]*)')

LEAF = re.compile(r'>\s*([^<>&]*[^<>&\s])\s*<')

DECLARATION = re.compile(r'\s*<\?xml.*?\?>', re.S)


def token() -> Tuple[str, str]:
    """A unique marker and the entity name that carries it."""

    tag = secrets.token_hex(5)

    return f'pxxe{tag}mark', f'pe{tag}'


def craft(body: str, marker: str, entity: str) -> Optional[str]:
    """
    The XML body with a document type that declares `entity` as `marker` and
    one text node replaced by a reference to it, or None when the body has no
    text node to carry the reference.

    Args:
        body: The original XML request body.
        marker: The value the entity expands to.
        entity: The entity's name.
    """

    declaration = ''
    rest = body
    found = DECLARATION.match(body)

    if found:
        declaration = found.group(0)
        rest = body[found.end():]

    root = ROOT.search(rest)

    if root is None:
        return None

    leaf = LEAF.search(rest, root.end())

    if leaf is None:
        return None

    cut = len(marker) // 2
    head, tail = marker[:cut], marker[cut:]
    injected = f'{rest[:leaf.start(1)]}&{entity};{tail}{rest[leaf.end(1):]}'
    doctype = f'<!DOCTYPE {root.group(1)} [<!ENTITY {entity} "{head}">]>'

    return f'{declaration}{doctype}{injected}'


def oob_bodies(body: str, url: str, entity: str = 'pxoob') -> List[str]:
    """
    The XML body rewritten to declare an external entity pointing at `url`,
    for blind detection: if the parser fetches the entity, a request reaches
    the callback even when nothing is reflected. Two forms are returned — a
    general entity referenced in a text node, and a parameter entity in the
    document type that fetches as the type is parsed — so a parser that
    blocks one may still fetch the other. Empty when the body has no element.
    """

    declaration = ''
    rest = body
    found = DECLARATION.match(body)

    if found:
        declaration = found.group(0)
        rest = body[found.end():]

    root = ROOT.search(rest)

    if root is None:
        return []

    out: List[str] = []
    leaf = LEAF.search(rest, root.end())

    if leaf is not None:
        injected = f'{rest[:leaf.start(1)]}&{entity};{rest[leaf.end(1):]}'
        out.append(f'{declaration}<!DOCTYPE {root.group(1)} [<!ENTITY {entity} SYSTEM "{url}">]>{injected}')

    out.append(f'{declaration}<!DOCTYPE {root.group(1)} [<!ENTITY % {entity} SYSTEM "{url}"> %{entity};]>{rest}')

    return out


def verdict(baseline: Dict[str, Any], response: Dict[str, Any], marker: str) -> Optional[str]:
    """
    Whether the answer carries the expanded marker the baseline did not,
    which means the parser resolved the declared entity.

    Returns the marker as evidence, else None.
    """

    if response.get('status_code') in (0, None):
        return None

    if marker in str(response.get('body') or '') and marker not in str(baseline.get('body') or ''):
        return marker

    return None
