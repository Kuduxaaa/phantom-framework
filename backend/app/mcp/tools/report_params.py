"""
Parameter types shared by the report tools.
"""

from typing import Annotated, Optional

from pydantic import Field

from app.core.reports.kinds import RenderFormat, ReportView


ReportId = Annotated[int, Field(description='Report id within the workspace (from report_list).')]

SectionId = Annotated[int, Field(description='Section id within the report (from report_get).')]

SectionText = Annotated[str, Field(description=(
    'Markdown, kept exactly as given, up to 256 KiB. Reference research objects with [[kind:id]] or '
    '[[kind:id|text]]: kinds flow, target, finding, scan, asset, note, payloads, attack, repeater, comparison, file.'
))]
"""
Annotated as plain `str` on purpose: the SDK JSON-decodes string
arguments of any other annotation.
"""

AppendText = Annotated[str, Field(description=(
    'Markdown added as a new paragraph at the end of the stored body, so a draft grows without rewriting '
    'text read redacted; not together with body.'
))]

TitleText = Annotated[str, Field(description='One-line title, up to 200 characters.')]

CommentText = Annotated[str, Field(description='Reviewer comment, up to 10,000 characters.')]

View = Annotated[Optional[ReportView], Field(description='technical (every section) or executive (summary and severity tables); default: the report\'s.')]

Format = Annotated[RenderFormat, Field(description='markdown or html (a standalone page); docx is a download from the interface only.')]
