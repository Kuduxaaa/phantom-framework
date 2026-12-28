"""
Apply the export redaction policy to a stored body.

`prepare_body_export` is what a download or export endpoint calls before
handing captured bytes to the user. Raw bytes that still carry a content
coding (gzip, br, ...) cannot be redacted in place, so a redacted export
of such a body uses the decoded bytes when available.
"""

from dataclasses import dataclass
from typing import Optional

from app.core.redaction.body import redact_bytes
from app.core.redaction.policy import ExportDecision, ExportMode, export_decision


@dataclass(frozen=True)
class BodyExport:
    """
    The outcome of preparing a body for export.

    Attributes:
        decision: 'redact', 'reveal', or 'ask' when the user must choose.
        data: Bytes to serve; None if a choice is pending or the body
            cannot be decoded for redaction.
        decoded: The bytes are decoded although raw bytes were requested,
            because raw coded bytes cannot be redacted.
    """

    decision: ExportDecision
    data:     Optional[bytes]
    decoded:  bool = False


def prepare_body_export(
    data:       bytes,
    plain:      Optional[bytes],
    media_type: Optional[str],
    mode:       ExportMode,
    reveal:     Optional[bool] = None,
) -> BodyExport:
    """
    Prepare stored body bytes for a server-side export.

    Args:
        data: The bytes requested (raw stored bytes or their decoded copy).
        plain: The same body with content codings removed, or None if
            they could not be removed.
        media_type: Media type of the body.
        mode: Export policy mode.
        reveal: The user's explicit choice for this export, if any.

    Returns:
        BodyExport with the bytes to serve.

    Raises:
        PermissionDeniedError: An unredacted export was requested while the
            policy always redacts.
    """

    decision = export_decision(mode, reveal)

    if decision == 'ask':
        return BodyExport(decision, None)

    if decision == 'reveal':
        return BodyExport(decision, data)

    if plain is None:
        return BodyExport(decision, None)

    return BodyExport(decision, redact_bytes(plain, media_type), decoded=data != plain)
