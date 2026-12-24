"""
Vocabulary of Asset Intelligence (`docs/guides/assets.md`).

Every value is stored as plain text, so the database needs no enum types
and a new member never needs a schema change.
"""

import enum

from typing import Dict, FrozenSet


class AssetType(str, enum.Enum):
    """
    What an asset is. Hosts are `domain` (a registrable name),
    `subdomain` (any name below one) and `ip`.
    """

    DOMAIN         = 'domain'
    SUBDOMAIN      = 'subdomain'
    IP             = 'ip'
    SERVICE        = 'service'
    ENDPOINT       = 'endpoint'
    PARAMETER      = 'parameter'
    API            = 'api'
    TECHNOLOGY     = 'technology'
    CERTIFICATE    = 'certificate'
    WEBSOCKET      = 'websocket'
    EMAIL          = 'email'
    REPOSITORY     = 'repository'
    CLOUD_RESOURCE = 'cloud_resource'


HOST_TYPES: FrozenSet[AssetType] = frozenset({AssetType.DOMAIN, AssetType.SUBDOMAIN, AssetType.IP})
"""
Types that are a host: services, endpoints and technologies hang off them.
"""


class ReviewState(str, enum.Enum):
    """
    The researcher's decision about an asset. Discovery never implies
    permission to test: a discovered asset waits in the review queue.
    """

    DISCOVERED = 'discovered'
    ACCEPTED   = 'accepted'
    IGNORED    = 'ignored'


class ScopeState(str, enum.Enum):
    """
    Where an asset stands against the workspace's scope rules, computed by
    the backend and never set by hand.
    """

    IN      = 'in'
    OUT     = 'out'
    UNKNOWN = 'unknown'


class SourceKind(str, enum.Enum):
    """
    Where an observation came from.
    """

    PROXY_FLOW = 'proxy_flow'
    SCAN       = 'scan'
    CRAWLER    = 'crawler'
    SIGNATURE  = 'signature'
    FINDING    = 'finding'
    TARGET     = 'target'
    IMPORT     = 'import'
    MANUAL     = 'manual'
    AGENT      = 'agent'
    PROVIDER   = 'provider'


DERIVED_SOURCES: FrozenSet[SourceKind] = frozenset({
    SourceKind.PROXY_FLOW,
    SourceKind.SCAN,
    SourceKind.CRAWLER,
    SourceKind.SIGNATURE,
    SourceKind.FINDING,
    SourceKind.TARGET,
})
"""
Sources a sync derives from stored research data; a rebuild recomputes
them. Imports, manual entries and agent proposals are never touched.
"""


class RelationKind(str, enum.Enum):
    """
    Typed, directed edges between assets and research objects.
    """

    CONTAINS      = 'contains'
    RESOLVES_TO   = 'resolves_to'
    SERVES        = 'serves'
    EXPOSES       = 'exposes'
    HAS_PARAMETER = 'has_parameter'
    USES          = 'uses'
    DESCRIBES     = 'describes'
    AFFECTED_BY   = 'affected_by'
    BELONGS_TO    = 'belongs_to'


class PeerKind(str, enum.Enum):
    """
    What the far end of a relation is.
    """

    ASSET   = 'asset'
    FINDING = 'finding'
    TARGET  = 'target'


class EventKind(str, enum.Enum):
    """
    Entries of an asset's change history.
    """

    CREATED  = 'created'
    OBSERVED = 'observed'
    CHANGED  = 'changed'
    REVIEWED = 'reviewed'
    SCOPED   = 'scoped'
    EDITED   = 'edited'
    REMOVED  = 'removed'
    RESTORED = 'restored'


class Actor(str, enum.Enum):
    """
    Who made a change: the user, an agent, or the backend's own sync.
    """

    USER   = 'user'
    AGENT  = 'agent'
    SYSTEM = 'system'


LEVELS: Dict[AssetType, int] = {
    AssetType.DOMAIN:         0,
    AssetType.SUBDOMAIN:      1,
    AssetType.IP:             1,
    AssetType.SERVICE:        2,
    AssetType.CERTIFICATE:    2,
    AssetType.API:            2,
    AssetType.ENDPOINT:       3,
    AssetType.WEBSOCKET:      3,
    AssetType.TECHNOLOGY:     3,
    AssetType.PARAMETER:      4,
    AssetType.EMAIL:          1,
    AssetType.REPOSITORY:     1,
    AssetType.CLOUD_RESOURCE: 1,
}
"""
Layer of each type in a top-down graph layout (findings sit at 5).
"""
