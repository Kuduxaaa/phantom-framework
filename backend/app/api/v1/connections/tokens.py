"""
Token endpoints. The plaintext of a token is in the create and rotate
responses only, which are marked `Cache-Control: no-store`.
"""

from typing import List

from fastapi import APIRouter, Response, status as http

from app.api.deps import Connections
from app.api.v1.connections.guard import UserOnly
from app.schemas.connections import TokenCreate, TokenIssued, TokenRead, TokenUpdate


router = APIRouter(prefix='/connections/tokens', tags=['connections'], dependencies=UserOnly)

NO_STORE = {'Cache-Control': 'no-store'}


@router.get('', response_model=List[TokenRead])
async def list_tokens(connections: Connections) -> List[TokenRead]:
    """
    Every token, active first, newest first; never a secret.
    """

    return await connections.tokens.list()


@router.post('', response_model=TokenIssued, status_code=http.HTTP_201_CREATED)
async def create_token(payload: TokenCreate, response: Response, connections: Connections) -> TokenIssued:
    """
    Issue a token; the response holds its plaintext, once. Announces
    `agent.token.updated`.
    """

    response.headers.update(NO_STORE)

    return await connections.tokens.create(payload)


@router.get('/{token_id}', response_model=TokenRead)
async def get_token(token_id: int, connections: Connections) -> TokenRead:
    """
    One token.
    """

    return await connections.tokens.get(token_id)


@router.patch('/{token_id}', response_model=TokenRead)
async def update_token(token_id: int, payload: TokenUpdate, connections: Connections) -> TokenRead:
    """
    Change name, description, grants, workspace or expiry; grant and workspace
    changes close the token's open streams.
    """

    return await connections.tokens.update(token_id, payload)


@router.post('/{token_id}/rotate', response_model=TokenIssued)
async def rotate_token(token_id: int, response: Response, connections: Connections) -> TokenIssued:
    """
    Issue a new secret with the same settings; the old token is revoked
    at once and its agents move to the new one.
    """

    response.headers.update(NO_STORE)

    return await connections.tokens.rotate(token_id)


@router.post('/{token_id}/revoke', response_model=TokenRead)
async def revoke_token(token_id: int, connections: Connections) -> TokenRead:
    """
    Revoke a token immediately and close its streams. Announces
    `agent.token.revoked`.
    """

    return await connections.tokens.revoke(token_id)
