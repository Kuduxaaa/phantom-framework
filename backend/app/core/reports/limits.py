"""
Fixed bounds of reports (`docs/guides/reports.md`).

Constants on purpose: the backend enforces each one whichever interface
the request came through. Going over one fails with `invalid_value` and
stores nothing.
"""

MAX_TITLE_CHARS = 200

MAX_REPORTS_PER_WORKSPACE = 500

MAX_SECTIONS_PER_REPORT = 300

MAX_SECTION_BODY_BYTES = 262_144
"""
UTF-8 bytes of one section body (256 KiB).
"""

MAX_FINDINGS_PER_REPORT = 200

MAX_NOTES_PER_REPORT = 50

MAX_EVIDENCE_PER_FINDING = 20
"""
Requests listed as evidence of one finding section.
"""

MAX_REFERENCES_PER_REPORT = 2_000
"""
Distinct `[[kind:id]]` references a whole report may hold.
"""

MAX_COMMENTS_PER_REPORT = 2_000

MAX_COMMENT_CHARS = 10_000

MAX_SNAPSHOTS_PER_REPORT = 200

MAX_META_CHARS = 200
"""
Characters of one metadata or branding value.
"""

MAX_FOOTER_CHARS = 500
