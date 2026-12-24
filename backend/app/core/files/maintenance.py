"""
Storage cleanup run before the workstation serves requests: incomplete
uploads and contents no revision references (orphans).
"""

from dataclasses import dataclass
from typing import Set

from app.core.files.layout import reference
from app.core.files.storage import LocalStorage, remove_quietly, shred



@dataclass
class SweepReport:
    """
    What one sweep removed.

    Attributes:
        tmp: Incomplete uploads.
        objects: Contents no revision references.
    """

    tmp:     int = 0
    objects: int = 0


def sweep(storage: LocalStorage, referenced: Set[str]) -> SweepReport:
    """
    Remove everything no row needs.

    Only safe while no upload is in flight, which is why it runs on start.

    Args:
        storage: The storage.
        referenced: Every storage reference the revision rows hold.

    Returns:
        The counts removed.
    """

    report = SweepReport()

    if storage.tmp.is_dir():
        for entry in storage.tmp.iterdir():
            remove_quietly(entry)
            report.tmp += 1

    for path in (storage.content_dir() / 'objects').glob('*/*'):
        if reference(path.name) not in referenced:
            (shred if storage.secure() else remove_quietly)(path)
            report.objects += 1

    return report
