"""
Annotation tools: read, set and batch-change the bookmark, note and tags
of flows, targets and findings.

Annotations an agent writes record `actor: agent`. Notes are stored as
given but reach agents through the MCP redaction policy, like captured
data, because a user may have pasted a credential into one; a note that
still carries a redaction placeholder is refused.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.annotations.limits import MAX_BATCH_IDS, MAX_QUERY_TAGS
from app.mcp.disclosure import RevealSecrets
from app.mcp.toolkit import Toolkit
from app.mcp.tools.annotation_params import Kind, NoteText, ObjectIds, TagIdList, refuse_masked_note
from app.mcp.tools.payload_params import optional
from app.models import AnnotationKind
from app.repositories import AnnotationFilter
from app.schemas.annotations import AnnotationBatch, AnnotationUpsert


def register(toolkit: Toolkit) -> None:
    """
    Register the annotation tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('annotation_get', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def annotation_get(
        kind:           Annotated[Optional[AnnotationKind], Field(description='Only this object kind; required with ids.')] = None,
        ids:            Annotated[Optional[List[int]], Field(max_length=MAX_BATCH_IDS, description='Only these object ids.')] = None,
        tag_ids:        Annotated[Optional[List[int]], Field(max_length=MAX_QUERY_TAGS, description='Objects carrying any of these tags.')] = None,
        bookmarked:     Annotated[Optional[bool], Field(description='Only bookmarked (true) or not bookmarked (false).')] = None,
        before_id:      Annotated[Optional[int], Field(description='Cursor: annotations with a smaller id (use next_before_id).')] = None,
        limit:          Annotated[int, Field(ge=1, le=MAX_BATCH_IDS, description='Page size.')] = 200,
        reveal_secrets: RevealSecrets = None,
    ) -> Dict[str, Any]:
        """
        Read annotations of the workspace, newest first: of given objects, or every object with a tag or a bookmark.

        Objects without an annotation are left out. Notes are masked by the
        MCP redaction policy (`redacted` tells which).

        Returns:
            {annotations: [Annotation {id, object_kind, object_id,
            bookmarked, note, tag_ids, actor, created_at, updated_at}],
            next_before_id, redacted}.
        """

        disclosure = await toolkit.disclosure(reveal_secrets)

        criteria = AnnotationFilter(
            kind       = kind,
            ids        = ids or [],
            tag_ids    = tag_ids or [],
            bookmarked = bookmarked,
            before_id  = before_id,
            limit      = limit,
        )

        async with toolkit.services() as services:
            rows = await services.annotations.annotations.list(criteria)

        return {
            'annotations':    disclosure.annotations(rows),
            'next_before_id': rows[-1].id if len(rows) == limit else None,
            **disclosure.marker,
        }

    @toolkit.tool('annotation_set', requires=(Resource.WORKSPACE, Action.UPDATE), idempotent=True)
    async def annotation_set(
        kind:       Kind,
        object_id:  Annotated[int, Field(description='Id of the flow, target, finding or asset.')],
        bookmarked: Annotated[Optional[bool], Field(description='Bookmark (true) or clear it (false); omit to keep.')] = None,
        note:       Optional[NoteText] = None,
        tag_ids:    Annotated[Optional[TagIdList], Field(description='Replaces the tags as a whole ([] removes them); omit to keep.')] = None,
    ) -> Dict[str, Any]:
        """
        Set the bookmark, note and tags of one flow, target, finding or asset; omitted arguments keep their value.

        An annotation left with nothing is deleted. Recorded with actor "agent".

        Returns:
            The annotation after the change (note masked by policy), with `redacted`.
        """

        refuse_masked_note(note)

        disclosure = await toolkit.disclosure()
        payload = AnnotationUpsert.model_validate(optional(bookmarked=bookmarked, note=note, tag_ids=tag_ids))

        async with toolkit.services() as services:
            result = await services.annotations.annotations.set(kind, object_id, payload)

        return {**disclosure.annotations([result])[0], **disclosure.marker}

    @toolkit.tool('annotation_batch', requires=(Resource.WORKSPACE, Action.UPDATE), idempotent=True)
    async def annotation_batch(
        kind:           Kind,
        ids:            ObjectIds,
        bookmarked:     Annotated[Optional[bool], Field(description='Bookmark (true) or clear (false) every object.')] = None,
        add_tag_ids:    Annotated[Optional[TagIdList], Field(description='Tags to add to every object.')] = None,
        remove_tag_ids: Annotated[Optional[TagIdList], Field(description='Tags to remove from every object.')] = None,
    ) -> Dict[str, Any]:
        """
        Bookmark, tag or untag many objects of one kind at once, all or nothing. Notes are not changed.

        Returns:
            {kind, affected, annotations: [state of every object, in order], redacted}.
        """

        disclosure = await toolkit.disclosure()

        payload = AnnotationBatch.model_validate({
            'kind':           kind,
            'ids':            ids,
            'bookmarked':     bookmarked,
            'add_tag_ids':    add_tag_ids or [],
            'remove_tag_ids': remove_tag_ids or [],
        })

        async with toolkit.services() as services:
            result = await services.annotations.batch.apply(payload)

        return {
            'kind':        result.kind.value,
            'affected':    result.affected,
            'annotations': disclosure.annotations(result.annotations),
            **disclosure.marker,
        }
