"""
Tag endpoints: list, create, rename or recolour, and delete a workspace's tags.
"""

from typing import List

from fastapi import APIRouter, status

from app.api.deps import Annotations
from app.schemas.annotations import TagCreate, TagRead, TagUpdate


router = APIRouter(tags=['annotations'])


@router.get('/tags', response_model=List[TagRead])
async def list_tags(annotations: Annotations) -> List[TagRead]:
    """
    The workspace's tags by name, with how many objects carry each.
    """

    return await annotations.tags.list()


@router.post('/tags', response_model=TagRead, status_code=status.HTTP_201_CREATED)
async def create_tag(payload: TagCreate, annotations: Annotations) -> TagRead:
    """
    Create a tag; names are unique, case-insensitively.
    """

    return await annotations.tags.create(payload)


@router.patch('/tags/{tag_id}', response_model=TagRead)
async def update_tag(tag_id: int, payload: TagUpdate, annotations: Annotations) -> TagRead:
    """
    Rename or recolour a tag.
    """

    return await annotations.tags.update(tag_id, payload)


@router.delete('/tags/{tag_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_tag(tag_id: int, annotations: Annotations) -> None:
    """
    Delete a tag; it leaves every annotation and saved view.
    """

    await annotations.tags.delete(tag_id)
