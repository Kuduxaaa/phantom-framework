"""
Session profiles of a workspace (`docs/guides/session-profiles.md`).
"""

from typing import List

from fastapi import APIRouter, Request, Response

from app.api.deps import SessionLogins, SessionProfiles
from app.api.v1.settings import refuse_agent_transport
from app.schemas.session_login import LoginDraft, LoginRead, LoginRunRead, LoginUpdate
from app.schemas.session_profiles import SessionProfileCreate, SessionProfileRead, SessionProfileUpdate


router = APIRouter(prefix='/session-profiles', tags=['session-profiles'])


@router.get('', response_model=List[SessionProfileRead])
async def list_profiles(profiles: SessionProfiles) -> List[SessionProfileRead]:
    """
    The workspace's test identities, by name: header names, cookie scopes and
    health; values never, hints of long values for the user only.
    """

    return await profiles.list()


@router.post('', response_model=SessionProfileRead, status_code=201)
async def create_profile(payload: SessionProfileCreate, profiles: SessionProfiles) -> SessionProfileRead:
    """
    Add a test identity (user only); values are encrypted at rest.
    """

    return await profiles.create(payload)


@router.get('/{profile_id}', response_model=SessionProfileRead)
async def get_profile(profile_id: int, profiles: SessionProfiles) -> SessionProfileRead:
    """
    One profile, without its values.
    """

    return await profiles.get(profile_id)


@router.patch('/{profile_id}', response_model=SessionProfileRead)
async def update_profile(profile_id: int, payload: SessionProfileUpdate, profiles: SessionProfiles) -> SessionProfileRead:
    """
    Change a profile (user only); a header or cookie sent with a null
    value keeps its stored value.
    """

    return await profiles.update(profile_id, payload)


@router.delete('/{profile_id}', status_code=204)
async def delete_profile(profile_id: int, profiles: SessionProfiles) -> Response:
    """
    Delete a profile (user only); tabs using it send without one.
    """

    await profiles.remove(profile_id)

    return Response(status_code=204)


@router.post('/{profile_id}/check', response_model=SessionProfileRead)
async def check_profile(profile_id: int, profiles: SessionProfiles) -> SessionProfileRead:
    """
    Send the profile's check request (scope and engagement rules apply,
    recorded in history) and record whether the identity still works.
    """

    return await profiles.check(profile_id)


def user_only(request: Request) -> None:
    """
    Login recipes handle the user's credentials: agent transports are
    refused.
    """

    refuse_agent_transport(request, 'session-profiles', 'Login recipes')


@router.get('/{profile_id}/login', response_model=LoginRead)
async def get_login(profile_id: int, logins: SessionLogins) -> LoginRead:
    """
    The profile's login recipe, its secrets by name and the references
    nothing fills.
    """

    return await logins.login(profile_id)


@router.put('/{profile_id}/login', response_model=LoginRead)
async def save_login(profile_id: int, payload: LoginUpdate, request: Request, logins: SessionLogins) -> LoginRead:
    """
    Replace the recipe and its secrets (user only); secret values written
    in the recipe are stored as references.
    """

    user_only(request)

    return await logins.save_login(profile_id, payload)


@router.post('/{profile_id}/login/draft', response_model=LoginRead)
async def draft_login(profile_id: int, payload: LoginDraft, request: Request, logins: SessionLogins) -> LoginRead:
    """
    Replace the recipe's steps with drafts of captured requests (user
    only); their credentials move into the profile's secrets.
    """

    user_only(request)

    return await logins.draft(profile_id, payload)


@router.post('/{profile_id}/login/run', response_model=LoginRunRead)
async def run_login(profile_id: int, request: Request, logins: SessionLogins) -> LoginRunRead:
    """
    Sign the identity in with its recipe (user only): steps are recorded
    with credentials replaced by references; when all pass the profile's
    headers and jar are rebuilt and it is marked healthy.
    """

    user_only(request)

    return await logins.run(profile_id)
