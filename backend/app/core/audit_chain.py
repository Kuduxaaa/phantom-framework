"""
A tamper-evident audit trail (`docs/reference/audit.md`).

Audit rows are sealed in blocks, in id order: each block's hash is the
SHA-256 of its rows' canonical digests, and each seal's chain hash is the
SHA-256 of the previous seal's chain hash and the block hash. Changing,
inserting or deleting a sealed row changes its block hash and breaks
every chain hash after it, so verification finds the first broken block.

Someone who controls the whole database could rewrite the rows and every
seal after them; the head hash, exported and kept outside Phantom, is
what proves an older state. Retention removes only whole sealed blocks:
the oldest remaining seal's `prev_hash` is the anchor that stays.
"""

import hashlib
import json

from datetime import datetime
from typing import Any, Dict, Iterable


GENESIS = '0' * 64

FIELDS = ('id', 'created_at', 'actor', 'agent_id', 'token_id', 'transport', 'operation', 'resource', 'action', 'outcome', 'error_code', 'object_refs')


def canonical(value: Any) -> Any:
    """
    A value as it is hashed: times in UTC ISO form without zone, other
    values as stored.
    """

    if isinstance(value, datetime):
        return value.replace(tzinfo=None).isoformat(timespec='microseconds')

    return value


def row_digest(row: Any) -> str:
    """
    The digest of one audit row: its fields as sorted, compact JSON.
    """

    data: Dict[str, Any] = {field: canonical(getattr(row, field, None)) for field in FIELDS}

    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':'), default=str).encode('utf-8')).hexdigest()


def block_hash(rows: Iterable[Any]) -> str:
    """
    The hash of a block of rows, in id order.
    """

    digest = hashlib.sha256()

    for row in rows:
        digest.update(row_digest(row).encode('ascii'))

    return digest.hexdigest()


def chain_hash(previous: str, block: str) -> str:
    """
    The next link of the chain.
    """

    return hashlib.sha256(f'{previous}:{block}'.encode('ascii')).hexdigest()
