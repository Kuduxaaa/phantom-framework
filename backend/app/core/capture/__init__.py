"""
What the proxy records in history (`docs/guides/proxy/capture.md`).

Pure capture filter logic: rules, the static asset preset and the filter
that combines them with the workspace scope. The module has no knowledge of
storage, schemas or the API.
"""

from app.core.capture.filter import RECORD_ALL, CaptureFilter, SkipReason
from app.core.capture.preset import STATIC_EXTENSIONS, STATIC_MIME_PREFIXES, STATIC_MIME_TYPES, is_static, path_extension
from app.core.capture.rules import CaptureRule, CaptureSample


__all__ = [
    'RECORD_ALL',
    'STATIC_EXTENSIONS',
    'STATIC_MIME_PREFIXES',
    'STATIC_MIME_TYPES',
    'CaptureFilter',
    'CaptureRule',
    'CaptureSample',
    'SkipReason',
    'is_static',
    'path_extension',
]
