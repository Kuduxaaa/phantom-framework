"""
Payload library references in signatures (`docs/guides/signatures.md`).

A request's `payloads` maps each placeholder to a list of values, or to
a reference to a payload collection: `collection:<id>`. Before a scan
runs, the runner loads the referenced collections the scan's workspace can
reach (its own and the global ones) and puts their values in place, so
the scanner only ever sees lists. A signature whose reference cannot be
resolved is skipped, never run with an empty list.
"""

import copy
import re

from typing import Any, Dict, List, Set


PATTERN = re.compile(r'^collection:(\d+)$')

MAX_VALUES = 5_000
"""
Values read from one referenced collection; larger collections are cut
to their first values, and the scan log says so.
"""


def reference(value: Any) -> int | None:
    """
    The collection id a payload value refers to, if it is a reference.
    """

    if not isinstance(value, str):
        return None

    match = PATTERN.match(value.strip())

    return int(match.group(1)) if match else None


def requests_of(definition: Dict[str, Any]) -> List[Dict[str, Any]]:
    requests = definition.get('requests') or []

    return [request for request in requests if isinstance(request, dict)]


def collection_refs(definition: Dict[str, Any]) -> Set[int]:
    """
    Every collection id a signature refers to.
    """

    found: Set[int] = set()

    for request in requests_of(definition):
        payloads = request.get('payloads')

        if isinstance(payloads, dict):
            found.update(ref for ref in map(reference, payloads.values()) if ref is not None)

    return found


def resolve(definition: Dict[str, Any], values: Dict[int, List[str]]) -> Dict[str, Any]:
    """
    A copy of the signature with every reference replaced by its values.

    Raises:
        KeyError: A referenced collection is not in `values`.
    """

    resolved = copy.deepcopy(definition)

    for request in requests_of(resolved):
        payloads = request.get('payloads')

        if not isinstance(payloads, dict):
            continue

        for name, value in list(payloads.items()):
            ref = reference(value)

            if ref is not None:
                payloads[name] = list(values[ref])

    return resolved
