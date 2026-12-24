"""
References between notes and research objects: resolving them, the
notes that reference an object (backlinks) and the workspace's reference
graph.

A note and the Markdown file it backs are one document, so
`[[note:id]]` and `[[file:id]]` of it are the same reference: backlinks
of either include links made with the other, and the graph draws both
to the note's node.
"""

from typing import Dict, Iterable, List, Optional, Tuple

from app.core.notes.limits import MAX_BACKLINKS, MAX_GRAPH_EDGES
from app.core.notes.links import LinkKind, find_links
from app.schemas.notes import Backlinks, GraphEdge, GraphNode, NoteGraph, NoteLinkRead
from app.services.notes.access import NoteAccess


Labels = Dict[Tuple[LinkKind, int], Optional[str]]


def key(kind: LinkKind, object_id: int) -> str:
    """
    The graph key of an object, `<kind>:<id>`.
    """

    return f'{kind.value}:{object_id}'


def node(kind: LinkKind, object_id: int, label: Optional[str]) -> GraphNode:
    """
    A graph node; a None label marks a missing object.
    """

    return GraphNode(
        key    = key(kind, object_id),
        kind   = kind,
        id     = object_id,
        label  = label if label is not None else f'{kind.value} {object_id}',
        exists = label is not None,
    )


class NoteLinkService(NoteAccess):
    """
    Resolve references and walk them backwards.
    """

    async def labels(self, pairs: Iterable[Tuple[LinkKind, int]]) -> Labels:
        """
        Current labels of referenced objects, one query per kind.

        Args:
            pairs: (kind, id) pairs.

        Returns:
            Label by pair; None for an object that is not in the workspace.
        """

        wanted: Dict[LinkKind, List[int]] = {}

        for kind, object_id in pairs:
            wanted.setdefault(kind, []).append(object_id)

        labels: Labels = {}

        for kind, ids in wanted.items():
            found = await self.objects.labels(kind, ids)

            for object_id in ids:
                labels[(kind, object_id)] = found.get(object_id)

        return labels

    async def resolve(self, body: str) -> List[NoteLinkRead]:
        """
        The references of a body, in first-mention order, resolved now.

        A missing object (deleted, or never in this workspace) reads
        `exists: false` with the alias or `<kind> <id>` as its label.
        """

        aliases: Dict[Tuple[LinkKind, int], Optional[str]] = {}

        for match in find_links(body):
            pair = (match.kind, match.object_id)
            aliases[pair] = aliases.get(pair) or match.alias

        labels = await self.labels(aliases)

        return [
            self.link(kind, object_id, labels.get((kind, object_id)), alias)
            for (kind, object_id), alias in aliases.items()
        ]

    async def resolve_many(self, bodies: List[str]) -> List[List[NoteLinkRead]]:
        """
        The references of several texts, resolved with one query per
        kind: how answers and messages are checked against the workspace.
        """

        found = [{(match.kind, match.object_id): match.alias for match in find_links(body)} for body in bodies]
        labels = await self.labels({pair for refs in found for pair in refs})

        return [[self.link(kind, object_id, labels.get((kind, object_id)), alias) for (kind, object_id), alias in refs.items()] for refs in found]

    @staticmethod
    def link(kind: LinkKind, object_id: int, label: Optional[str], alias: Optional[str] = None) -> NoteLinkRead:
        """
        One resolved reference.
        """

        return NoteLinkRead(
            kind   = kind,
            id     = object_id,
            label  = label if label is not None else (alias or f'{kind.value} {object_id}'),
            exists = label is not None,
            alias  = alias,
        )

    async def names(self, kind: LinkKind, object_id: int) -> List[Tuple[LinkKind, int]]:
        """
        Every reference that names the same object: a note with the files
        it backs, a note-backed file with its note; any other object only
        by itself.
        """

        if kind == LinkKind.FILE:
            note_id = (await self.objects.file_notes([object_id])).get(object_id)

            if note_id is None:
                return [(kind, object_id)]

            kind, object_id = LinkKind.NOTE, note_id

        if kind == LinkKind.NOTE:
            return [(kind, object_id), *((LinkKind.FILE, file_id) for file_id in await self.objects.note_files(object_id))]

        return [(kind, object_id)]

    async def citing(self, kind: LinkKind, object_id: int) -> List[int]:
        """
        Ids of the notes that reference an object under any of its names.
        """

        return await self.links.citing(await self.names(kind, object_id), MAX_BACKLINKS)

    async def backlinks(self, kind: LinkKind, object_id: int) -> Backlinks:
        """
        The notes of a workspace that reference one object, most recently
        changed first, archived ones included. The object need not exist
        any more.

        Raises:
            NotFoundError: The workspace does not exist.
        """

        await self.workspace()

        labels = await self.labels([(kind, object_id)])
        ids = await self.citing(kind, object_id)
        rows = await self.notes.with_heads(ids)

        return Backlinks(object=self.link(kind, object_id, labels[(kind, object_id)]), notes=await self.summaries(rows))

    async def graph(self, include_archived: bool = False) -> NoteGraph:
        """
        The workspace's notes, the objects they reference and each reference.

        Every note is a node, referenced or not; a referenced object that
        is missing is a node with `exists: false`. A reference to a
        note-backed file is drawn to its note. At most 5,000 edges.

        Raises:
            NotFoundError: The workspace does not exist.
        """

        await self.workspace()

        edges = await self.links.edges(include_archived, MAX_GRAPH_EDGES + 1)
        truncated = len(edges) > MAX_GRAPH_EDGES
        edges = edges[:MAX_GRAPH_EDGES]

        documents = await self.objects.file_notes([object_id for _, kind, object_id in edges if kind == LinkKind.FILE.value])
        pairs = []

        for note_id, kind, object_id in edges:
            target = (LinkKind.NOTE, documents[object_id]) if kind == LinkKind.FILE.value and object_id in documents else (LinkKind(kind), object_id)

            if target != (LinkKind.NOTE, note_id):
                pairs.append((note_id, target))

        pairs = list(dict.fromkeys(pairs))
        targets = list(dict.fromkeys(target for _, target in pairs))
        labels = await self.labels(targets)
        notes = await self.notes.listing(include_archived)

        nodes = {key(LinkKind.NOTE, note_id): node(LinkKind.NOTE, note_id, title) for note_id, title in notes}

        for kind, object_id in targets:
            nodes.setdefault(key(kind, object_id), node(kind, object_id, labels.get((kind, object_id))))

        links = [GraphEdge(source=key(LinkKind.NOTE, note_id), target=key(*target)) for note_id, target in pairs]

        return NoteGraph(nodes=list(nodes.values()), edges=links, truncated=truncated)
