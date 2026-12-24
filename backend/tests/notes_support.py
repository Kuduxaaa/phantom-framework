"""
Helpers shared by the research note tests: note, folder and revision
calls over the REST API and direct database reads.
"""

from datetime import timedelta
from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.models.notes import NoteRevision

from tests.annotations_support import workspace_url


JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'


def notes_url() -> str:
    """
    The note routes of a workspace.
    """

    return f'{workspace_url()}/notes'


def create(client: TestClient, status: int = 201, **fields: Any) -> Dict[str, Any]:
    """
    Create a note.
    """

    response = client.post(notes_url(), json=fields)

    assert response.status_code == status, response.text

    return response.json()


def patch(client: TestClient, note_id: int, status: int = 200, **fields: Any) -> Dict[str, Any]:
    """
    Change a note.
    """

    response = client.patch(f'{notes_url()}/{note_id}', json=fields)

    assert response.status_code == status, response.text

    return response.json()


def read(client: TestClient, note_id: int, status: int = 200) -> Dict[str, Any]:
    """
    Read one note.
    """

    response = client.get(f'{notes_url()}/{note_id}')

    assert response.status_code == status, response.text

    return response.json()


def page(client: TestClient, status: int = 200, **query: Any) -> Dict[str, Any]:
    """
    One page of the note list.
    """

    response = client.get(notes_url(), params=query)

    assert response.status_code == status, response.text

    return response.json()


def titles(client: TestClient, **query: Any) -> List[str]:
    """
    Titles of the first page of the note list.
    """

    return [item['title'] for item in page(client, **query)['items']]


def folder(client: TestClient, name: str, parent_id: Optional[int] = None, status: int = 201) -> Dict[str, Any]:
    """
    Create a folder.
    """

    response = client.post(f'{notes_url()}/folders', json={'name': name, 'parent_id': parent_id})

    assert response.status_code == status, response.text

    return response.json()


def revisions(client: TestClient, note_id: int) -> List[Dict[str, Any]]:
    """
    A note's revision list.
    """

    response = client.get(f'{notes_url()}/{note_id}/revisions')

    assert response.status_code == 200, response.text

    return response.json()


def run_sql(client: TestClient, statement: str, **params: Any) -> List[Any]:
    """
    Run one SQL statement in its own committed unit of work.

    Returns:
        Result rows for a SELECT, else [].
    """

    async def execute() -> List[Any]:
        """
        Execute and commit.
        """

        async with client.app.state.container.session_factory() as session:
            result = await session.execute(text(statement), params)
            rows = list(result.all()) if result.returns_rows else []

            await session.commit()

            return rows

    return client.portal.call(execute)


def age_revisions(client: TestClient, note_id: int, seconds: int = 600) -> None:
    """
    Move every revision of a note into the past, as if its saves were
    that long ago.
    """

    async def shift() -> None:
        """
        Move the timestamps through the model, so any database takes them.
        """

        async with client.app.state.container.session_factory() as session:
            revisions = (await session.execute(select(NoteRevision).where(NoteRevision.note_id == note_id))).scalars().all()

            for revision in revisions:
                revision.created_at = revision.created_at - timedelta(seconds=seconds)

            await session.commit()

    client.portal.call(shift)


def stored_body(client: TestClient, note_id: int) -> str:
    """
    A note's body as stored.
    """

    return run_sql(client, 'SELECT body FROM research_notes WHERE id = :id', id=note_id)[0][0]
