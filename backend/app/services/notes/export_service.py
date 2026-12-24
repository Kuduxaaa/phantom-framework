"""
Notes exported as Markdown under the export redaction policy.

One note downloads as a `.md` file, several (a folder, chosen ids or the
whole workspace) as a ZIP of `.md` files laid out by folder. `portable`
replaces references with the text a reader sees and leaves every id out
(`app.core.notes.export`). The export policy applies to the finished
text exactly as to body downloads: `redact` masks credentials, `reveal`
keeps them, `ask` needs an explicit choice per export.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple

from app.core.redaction.spans import find_secrets
from app.schemas.finding_transfer import ExportReview, ExportReviewItem
from app.core.exceptions import ConflictError, InvalidValueError
from app.core.notes.export import NoteDocument, bundle, file_path, render_note
from app.core.notes.limits import MAX_EXPORT_BYTES, MAX_EXPORT_NOTES
from app.core.notes.links import distinct_links
from app.core.notes.text import slug
from app.core.redaction import redact_text
from app.core.redaction.policy import EXPORT_SETTING, export_decision
from app.models import Note, NoteFolder
from app.services.notes.folder_service import NoteFolderService
from app.services.notes.link_service import NoteLinkService
from app.services.notes.views import as_utc
from app.services.setting_service import SettingService


@dataclass(frozen=True)
class NoteExport:
    """
    A finished export.

    Attributes:
        filename: Download file name.
        media_type: `text/markdown` or `application/zip`.
        data: Bytes to serve.
        count: Notes included.
        redacted: Credentials were masked.
    """

    filename:   str
    media_type: str
    data:       bytes
    count:      int
    redacted:   bool


class NoteExportService(NoteFolderService):
    """
    Markdown exports of notes.
    """

    async def redacts(self, reveal: Optional[bool]) -> bool:
        """
        Whether this export masks credentials, from the export policy.

        Raises:
            ConflictError: The policy asks and no choice was given.
            PermissionDeniedError: `reveal=true` while the policy always
                redacts.
        """

        policy = await SettingService(self.session, self.bus).redaction()
        decision = export_decision(policy.export.mode, reveal)

        if decision == 'ask':
            raise ConflictError(
                'Choose whether this export includes secrets',
                details = {'policy': EXPORT_SETTING, 'confirm': 'reveal=true or reveal=false'},
            )

        return decision == 'redact'

    async def render(self, notes: Sequence[Note], tree: Dict[int, NoteFolder], portable: bool, redact: bool) -> List[Tuple[NoteDocument, str]]:
        """
        (document, text) per note, with references labelled once for all.
        """

        linker = NoteLinkService(self.session, self.bus)
        pairs = {pair for note in notes for pair in distinct_links(note.body)} if portable else set()
        labels = await linker.labels(pairs) if pairs else {}
        rendered = []

        for note in notes:
            document = NoteDocument(
                id         = note.id,
                title      = note.title,
                body       = note.body,
                tags       = [tag.name for tag in note.tags],
                template   = note.template,
                created_at = as_utc(note.created_at) if note.created_at else None,
                updated_at = as_utc(note.updated_at) if note.updated_at else None,
                folder     = self.path(tree, note.folder_id),
            )

            text = render_note(document, labels, portable)
            rendered.append((document, redact_text(text) if redact else text))

        return rendered

    async def export_note(self, note_id: int, portable: bool, reveal: Optional[bool]) -> NoteExport:
        """
        One note as a Markdown file.
        """

        note = await self.owned(note_id)
        redact = await self.redacts(reveal)
        [(document, text)] = await self.render([note], await self.tree(), portable, redact)

        return NoteExport(f'{slug(document.title)}.md', 'text/markdown; charset=utf-8', text.encode('utf-8'), 1, redact)

    async def export_many(
        self,
        folder_id:        Optional[int],
        ids:              Sequence[int],
        portable:         bool,
        include_archived: bool,
        reveal:           Optional[bool],
    ) -> NoteExport:
        """
        Several notes as a ZIP: chosen ids, a folder with its subfolders,
        or (neither) the whole workspace.

        Raises:
            NotFoundError: The workspace, folder or a chosen note is not found.
            InvalidValueError: More than 1,000 notes or 32 MiB of text.
        """

        await self.workspace()

        redact = await self.redacts(reveal)
        tree = await self.tree()

        if ids:
            notes = [await self.owned(note_id) for note_id in dict.fromkeys(ids)]

        else:
            if folder_id is not None:
                await self.folder(folder_id)

            scope = self.descendants(tree, folder_id) if folder_id is not None else None
            notes = await self.notes.in_folders(scope, include_archived, MAX_EXPORT_NOTES + 1)

        self.check_bounds(notes)

        taken: Set[str] = set()
        files = [(file_path(document, taken), text) for document, text in (await self.render(notes, tree, portable, redact) if notes else [])]
        name = slug(tree[folder_id].name, 'notes') if folder_id is not None and not ids else 'notes'

        return NoteExport(f'{name}.zip', 'application/zip', bundle(files), len(files), redact)

    async def review(self, folder_id: Optional[int], ids: Sequence[int], include_archived: bool) -> ExportReview:
        """
        The credentials an export of these notes (the same choice as
        `export_many`, or one note by id) would carry; nothing is
        exported.
        """

        await self.workspace()

        policy = (await SettingService(self.session, self.bus).redaction()).export.mode

        if ids:
            notes = [await self.owned(note_id) for note_id in dict.fromkeys(ids)]
        else:
            tree = await self.tree()

            if folder_id is not None:
                await self.folder(folder_id)

            scope = self.descendants(tree, folder_id) if folder_id is not None else None
            notes = await self.notes.in_folders(scope, include_archived, MAX_EXPORT_NOTES + 1)

        by_kind: Dict[str, int] = {}
        items: List[ExportReviewItem] = []
        found = 0

        for note in notes:
            fields = []
            kinds = []

            for name, text in (('title', note.title or ''), ('text', note.body or '')):
                spans = find_secrets(text) if text else []

                if spans:
                    fields.append(name)

                    for span in spans:
                        by_kind[span.kind] = by_kind.get(span.kind, 0) + 1
                        kinds.append(span.kind)

            if fields:
                found += 1

                if len(items) < 50:
                    items.append(ExportReviewItem(id=note.id, title=(note.title or 'Untitled')[:200], fields=fields, kinds=sorted(set(kinds))))

        by_field = {'text': sum(1 for item in items if 'text' in item.fields)}

        return ExportReview(findings=len(notes), with_secrets=found, by_kind=by_kind, by_field=by_field, items=items, policy=policy)

    @staticmethod
    def check_bounds(notes: Sequence[Note]) -> None:
        """
        Refuse an export past the note or byte bound.

        Raises:
            InvalidValueError: Too many notes or bytes.
        """

        size = sum(note.size for note in notes)

        if len(notes) > MAX_EXPORT_NOTES or size > MAX_EXPORT_BYTES:
            raise InvalidValueError(
                f'An export holds at most {MAX_EXPORT_NOTES:,} notes and {MAX_EXPORT_BYTES // 1_048_576} MiB; export a folder at a time',
                details = {'notes_limit': MAX_EXPORT_NOTES, 'bytes_limit': MAX_EXPORT_BYTES},
            )
