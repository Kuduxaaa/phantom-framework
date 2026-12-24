"""
Drafts: what one piece of evidence says about assets and their
relations, before it is matched against the inventory.

Pure data shared by the flow reader, the imports and manual entry. A
draft names an asset by its type and canonical key; the writer turns
drafts into rows, deduplicating on that pair.
"""

import hashlib

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from app.core.assets.limits import MAX_KEY_CHARS, MAX_VALUE_CHARS
from app.core.assets.types import AssetType, PeerKind, RelationKind


Identity = Tuple[AssetType, str]
"""
(type, canonical key): what makes two assets the same asset.
"""


def bounded_key(key: str) -> str:
    """
    A canonical key that fits the column: longer keys keep their start
    and end in a SHA-256 of the whole key, so they stay unique.
    """

    if len(key) <= MAX_KEY_CHARS:
        return key

    digest = hashlib.sha256(key.encode('utf-8')).hexdigest()

    return f'{key[:MAX_KEY_CHARS - 66]}#{digest}'


@dataclass
class AssetDraft:
    """
    One asset as a piece of evidence shows it.

    Attributes:
        type: Asset type.
        key: Canonical key (dedup identity within the workspace and type).
        value: What the interface shows.
        host: Canonical host the asset lives on, for scope and filters.
        attributes: Type-specific facts (port, method, version...).
        confidence: How sure this evidence is, 0 to 1.
        details: Small facts about this one observation.
    """

    type:       AssetType
    key:        str
    value:      str
    host:       Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0
    details:    Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """
        Keep the key and value within their columns.
        """

        self.key = bounded_key(self.key)
        self.value = self.value[:MAX_VALUE_CHARS]

    @property
    def identity(self) -> Identity:
        """
        The (type, key) pair.
        """

        return self.type, self.key


@dataclass
class RelationDraft:
    """
    One directed edge as a piece of evidence shows it.

    Attributes:
        source: Identity of the asset the edge starts at.
        relation: Edge type.
        target: Identity of the asset it ends at, for asset peers.
        peer_kind: What the far end is.
        peer_id: Finding or target id, for those peers.
        confidence: How sure this evidence is, 0 to 1.
        details: Facts about the edge (a technology's version on a host).
    """

    source:     Identity
    relation:   RelationKind
    target:     Optional[Identity] = None
    peer_kind:  PeerKind = PeerKind.ASSET
    peer_id:    Optional[int] = None
    confidence: float = 1.0
    details:    Dict[str, Any] = field(default_factory=dict)


@dataclass
class Evidence:
    """
    Everything one source record (a flow, a finding, an import row) says.

    Attributes:
        assets: Asset drafts, each observed once.
        relations: Edge drafts between them or to findings and targets.
        index: The drafts by identity.
    """

    assets:    List[AssetDraft] = field(default_factory=list)
    relations: List[RelationDraft] = field(default_factory=list)
    index:     Dict[Identity, AssetDraft] = field(default_factory=dict, repr=False)

    def add(self, draft: AssetDraft) -> AssetDraft:
        """
        Add an asset draft unless the same identity is already there.

        Returns:
            The draft kept for that identity.
        """

        existing = self.index.get(draft.identity)

        if existing is not None:
            return existing

        self.index[draft.identity] = draft
        self.assets.append(draft)

        return draft

    def link(self, source: AssetDraft, relation: RelationKind, target: AssetDraft, confidence: float = 1.0, **details: Any) -> None:
        """
        Add an edge between two asset drafts.
        """

        self.relations.append(RelationDraft(
            source     = source.identity,
            relation   = relation,
            target     = target.identity,
            confidence = confidence,
            details    = details,
        ))

    def merge(self, other: 'Evidence') -> None:
        """
        Add another piece of evidence's drafts to this one.
        """

        for draft in other.assets:
            self.add(draft)

        self.relations.extend(other.relations)
