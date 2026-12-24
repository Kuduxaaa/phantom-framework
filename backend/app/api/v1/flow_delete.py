"""
Deleting chosen flows from a workspace's history (`docs/guides/proxy/index.md`).

Registered before the proxy router, so `POST /flows/delete`
is never read as a flow id. The whole history is cleared with
`DELETE /flows` (proxy router).
"""

from fastapi import APIRouter

from app.api.deps import FlowDeletes
from app.schemas.proxy import FlowDeleteRequest, FlowDeleteResult


router = APIRouter(tags=['proxy'])


@router.post('/flows/delete', response_model=FlowDeleteResult)
async def delete_flows(payload: FlowDeleteRequest, flows: FlowDeletes) -> FlowDeleteResult:
    """
    Delete up to 1000 flows of a workspace with their annotations and
    WebSocket frames. Unknown ids are ignored.
    """

    return await flows.delete(payload.ids)


@router.delete('/flows/{flow_id}', response_model=FlowDeleteResult)
async def delete_flow(flow_id: int, flows: FlowDeletes) -> FlowDeleteResult:
    """
    Delete one flow of a workspace with its annotations and WebSocket frames;
    404 when the flow is not in this workspace.
    """

    return await flows.delete_one(flow_id)
