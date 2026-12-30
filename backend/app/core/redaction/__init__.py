"""
Server-side redaction of credentials.

Pure functions with no I/O: they take text, header pairs, bodies or
records and return redacted copies, never changing their input or any
stored bytes. Detection mirrors the interface (`frontend/src/utils/
secrets.ts`); both run the shared vectors in
`tests/fixtures/redaction_cases.json`.
"""

from app.core.redaction.body import redact_body, redact_bytes, redact_json
from app.core.redaction.channel import agent_call, in_agent_call
from app.core.redaction.export import BodyExport, prepare_body_export
from app.core.redaction.patterns import is_sensitive_header, is_sensitive_name
from app.core.redaction.policy import export_decision, mcp_reveals
from app.core.redaction.spans import SecretSpan, find_secrets
from app.core.redaction.structures import (
    redact_annotation,
    redact_evidence,
    redact_finding,
    redact_flow,
    redact_intercept_item,
    redact_log,
    redact_message_body,
    redact_scan,
)
from app.core.redaction.text import (
    mask_value,
    placeholder,
    redact_header,
    redact_headers,
    redact_query,
    redact_text,
    redact_url,
)
from app.core.redaction.walker import redact_data


__all__ = [
    'BodyExport',
    'SecretSpan',
    'agent_call',
    'export_decision',
    'find_secrets',
    'in_agent_call',
    'is_sensitive_header',
    'is_sensitive_name',
    'mask_value',
    'mcp_reveals',
    'placeholder',
    'prepare_body_export',
    'redact_annotation',
    'redact_body',
    'redact_bytes',
    'redact_data',
    'redact_evidence',
    'redact_finding',
    'redact_flow',
    'redact_header',
    'redact_headers',
    'redact_intercept_item',
    'redact_json',
    'redact_log',
    'redact_message_body',
    'redact_query',
    'redact_scan',
    'redact_text',
    'redact_url',
]
