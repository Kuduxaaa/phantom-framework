"""
Note use cases: list and search, read, create (from a template), change,
append, archive, restore and delete.
"""

from typing import List, Optional

from app.core.conflicts import changed_since
from app.core.exceptions import ConflictError, InvalidValueError
from app.core.notes.limits import MAX_NOTES_PER_VAULT, MAX_SEARCH_TERMS
from app.core.notes.links import LinkKind
from app.core.notes.templates import TEMPLATES
from app.models import Note
from app.repositories import NoteFilter
from app.schemas.notes import NoteCreate, NotePage, NoteRead, NoteRef, NoteUpdate, TemplateRead
from app.services.notes.access import DELETED_EVENT, current_actor, current_agent_id
from app.services.notes.backing import attach_file
from app.services.notes.content import NoteContent
from app.services.notes.folder_service import NoteFolderService, tree_lock
from app.services.notes.link_service import NoteLinkService
from app.services.notes.views import encode_cursor, note_summary, utcnow


def search_terms(search: Optional[str]) -> List[str]:
    """
    Distinct lower-case search terms, at most eight.
    """

    return list(dict.fromkeys((search or '').lower().split()))[:MAX_SEARCH_TERMS]


def appended(body: str, text: str) -> str:
    """
    A body with text added as a new paragraph at its end.
    """

    return f'{body.rstrip()}\n\n{text}' if body.strip() else text



class NoteService(NoteContent):
    """
    Notes of a vault.
    """

    @staticmethod
    def templates() -> List[TemplateRead]:
        """
        The built-in templates.
        """

        return [TemplateRead(name=item.name, title=item.title, description=item.description, body=item.body) for item in TEMPLATES.values()]

    async def list(
        self,
        vault_id:  int,
        criteria:  NoteFilter,
        folder_id: Optional[int] = None,
        recursive: bool = False,
        search:    Optional[str] = None,
    ) -> NotePage:
        """
        One page of a vault's notes, best match and newest change first.

        Args:
            vault_id: Owning vault.
            criteria: Filters and cursor (folders and terms are filled in).
            folder_id: Only notes of this folder.
            recursive: Include the folder's subfolders.
            search: Words that must each appear in the title or body.

        Returns:
            Summaries and the next cursor.

        Raises:
            NotFoundError: The vault or the folder is not found.
        """

        await self.vault(vault_id)

        if folder_id is not None:
            await self.folder(vault_id, folder_id)

            folders = NoteFolderService(self.session, self.bus)
            criteria.folder_ids = folders.descendants(await folders.tree(vault_id), folder_id) if recursive else [folder_id]

        criteria.terms = search_terms(search)
        rows = await self.notes.search(vault_id, criteria)
        items = await self.summaries([(note, head) for note, head, _ in rows])
        last = rows[-1] if len(rows) == criteria.limit else None

        return NotePage(items=items, next_cursor=encode_cursor(last[2], last[0]) if last else None)

    async def get(self, vault_id: int, note_id: int) -> NoteRead:
        """
        One note with its body, resolved references and backlinks.
        """

        return await self.read(await self.owned(vault_id, note_id))

    async def read(self, note: Note) -> NoteRead:
        """
        The full representation of a note.
        """

        linker = NoteLinkService(self.session, self.bus)
        links = await linker.resolve(note.vault_id, note.body)
        citing = await linker.citing(note.vault_id, LinkKind.NOTE, note.id)
        cited_by = await self.notes.titles(note.vault_id, citing)
        refs = [NoteRef(id=note_id, title=title, archived_at=archived_at) for note_id, title, archived_at in cited_by]

        return NoteRead(
            **note_summary(note, note.body, len(links)).model_dump(),
            body           = note.body,
            links          = links,
            backlinks      = refs,
            revision_count = await self.revisions.count_for(note.id),
            file_id        = next(iter(await self.objects.note_files(note.vault_id, note.id)), None),
        )

    async def create(self, vault_id: int, payload: NoteCreate) -> NoteRead:
        """
        Create a note, from a built-in template when one is named, and
        the Markdown file it backs in the same transaction.

        Raises:
            NotFoundError: The vault or the folder is not found.
            InvalidValueError: Too many notes, a foreign tag, or a body over
                the bounds.
        """

        await self.vault(vault_id)

        if await self.notes.count_for_vault(vault_id) >= MAX_NOTES_PER_VAULT:
            raise InvalidValueError(f'A workspace may keep at most {MAX_NOTES_PER_VAULT:,} notes', details={'limit': MAX_NOTES_PER_VAULT})

        if payload.folder_id is not None:
            await self.folder(vault_id, payload.folder_id)

        now = utcnow()
        actor = current_actor()
        start = TEMPLATES[payload.template].render(now) if payload.template else {'title': 'Untitled', 'body': ''}

        note = Note(
            vault_id   = vault_id,
            folder_id  = payload.folder_id,
            pinned     = payload.pinned,
            template   = payload.template.value if payload.template else None,
            actor      = actor,
            created_at = now,
            updated_at = now,
            tags       = await self.vault_tags(vault_id, payload.tag_ids),
        )

        title = payload.title or start['title']
        body = payload.body if payload.body is not None else start['body']

        async with tree_lock(vault_id):
            await self.write(note, title, body, actor, now)

            file = await attach_file(self.session, note, current_agent_id(), now)

            await self.commit()

        if file is not None:
            self.followed.append({'id': file.id, 'vault_id': file.vault_id, 'note_id': note.id, 'version': file.version})

        await self.changed('created', note)

        return await self.read(note)

    async def update(self, vault_id: int, note_id: int, payload: NoteUpdate, append: Optional[str] = None) -> NoteRead:
        """
        Change a note; omitted fields are unchanged. `append` adds text as
        a new paragraph at the end of the stored body (agents' journals).

        Raises:
            NotFoundError: The note or the folder is not found.
            InvalidValueError: Both body and append, a foreign tag, or a
                body over the bounds.
        """

        note = await self.owned(vault_id, note_id)
        sent = payload.model_fields_set

        if payload.base_updated_at is not None and (payload.title is not None or payload.body is not None) and changed_since(note.updated_at, payload.base_updated_at):
            raise ConflictError(
                'This note changed since you started editing it',
                details = {'reason': 'stale', 'updated_at': note.updated_at.isoformat() if note.updated_at else None, 'actor': note.actor},
            )

        if append is not None and payload.body is not None:
            raise InvalidValueError('Send either body or append, not both', details={'field': 'append'})

        if 'folder_id' in sent:
            if payload.folder_id is not None:
                await self.folder(vault_id, payload.folder_id)

            note.folder_id = payload.folder_id

        if payload.pinned is not None:
            note.pinned = payload.pinned

        if 'template' in sent:
            note.template = payload.template.value if payload.template else None

        if 'tag_ids' in sent:
            note.tags = await self.vault_tags(vault_id, payload.tag_ids or [])

        now = utcnow()
        actor = current_actor()
        body = appended(note.body, append) if append is not None else (payload.body if payload.body is not None else note.body)

        note.actor = actor
        note.updated_at = now

        await self.write(note, payload.title or note.title, body, actor, now, force=payload.resolve_conflict)
        await self.session.flush()
        await self.follow_files(note)
        await self.commit()
        await self.changed('updated', note)

        return await self.read(note)

    async def archive(self, vault_id: int, note_id: int, archived: bool) -> NoteRead:
        """
        Archive a note (left out of default lists) or restore it.
        """

        note = await self.owned(vault_id, note_id)
        now = utcnow()

        note.archived_at = now if archived else None
        note.actor = current_actor()
        note.updated_at = now

        await self.session.flush()
        await self.follow_files(note)
        await self.commit()
        await self.changed('archived' if archived else 'restored', note)

        return await self.read(note)

    async def delete(self, vault_id: int, note_id: int) -> None:
        """
        Delete a note with its revisions, references and tag links, and
        the file it backs. Notes that reference it keep the reference,
        read as missing.
        """

        note = await self.owned(vault_id, note_id)
        files = await self.backed_files(note.id)

        await self.notes.delete(note)
        await self.commit()

        await self.announce(DELETED_EVENT, {'id': note_id, 'vault_id': vault_id}, vault_id=vault_id)
        await self.files_gone(vault_id, files)
