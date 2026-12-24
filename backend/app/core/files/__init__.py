"""
Workspace files core (`docs/files/index.md`): pure rules and the storage
adapter, no database.

| Module | Concern |
|---|---|
| `limits` | Fixed bounds |
| `names` | Safe names and relative paths |
| `note_names` | The names of files of notes written in Notes |
| `sniff` | Type, kind, flags and quarantine from the leading bytes |
| `layout` | Storage paths, references and checked reads |
| `storage` | Managed local storage: streamed, bounded, atomic writes |
| `maintenance` | The start-up sweep of incomplete and orphaned contents |
| `redaction` | File records masked for agents |
"""

from app.core.files.layout import reference
from app.core.files.maintenance import SweepReport, sweep
from app.core.files.names import clean_name, copy_name, extension, name_key, split_path, stem
from app.core.files.note_names import note_file_name
from app.core.files.redaction import redact_file_record
from app.core.files.sniff import INLINE_MIMES, TEXT_KINDS, Sniffed, classify
from app.core.files.storage import LimitExceeded, LocalStorage, Received


__all__ = [
    'INLINE_MIMES',
    'LimitExceeded',
    'LocalStorage',
    'Received',
    'Sniffed',
    'SweepReport',
    'TEXT_KINDS',
    'classify',
    'clean_name',
    'copy_name',
    'extension',
    'name_key',
    'note_file_name',
    'redact_file_record',
    'reference',
    'split_path',
    'stem',
    'sweep',
]
