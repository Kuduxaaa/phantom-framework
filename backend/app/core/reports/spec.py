"""
The shape of a report template: its sections, what each starts with, what
to write in it and which ones must be written before export. A body is
real report text; a hint is advice the editor shows in an empty section
and is never part of the report.
"""

from dataclasses import dataclass
from typing import Tuple

from app.core.reports.kinds import ReportTemplate, ReportView, SectionKind


SCOPE_MARK = '{scope}'
"""
Replaced in a starter body with the workspace's scope when a report is made.
"""


@dataclass(frozen=True)
class SectionSpec:
    """
    One section a template starts with.

    Attributes:
        kind: Section kind.
        title: Heading.
        body: Markdown the section starts with.
        hint: What to write, shown while the section is empty.
        required: Must be included and written before export.
        included: Rendered by default.
    """

    kind:     SectionKind
    title:    str
    body:     str = ''
    hint:     str = ''
    required: bool = False
    included: bool = True


@dataclass(frozen=True)
class TemplateSpec:
    """
    A built-in report template.

    Attributes:
        name: Template id stored on reports.
        title: Default report title.
        description: What the template is for.
        audience: Default view of reports made from it.
        sections: Sections in order; finding sections go right after the
            `findings` section.
        finding_title: Heading of the block of finding sections, empty
            for none.
        required_meta: Metadata fields that must be filled before export.
        finding_hint: What to write in each finding section.
    """

    name:          ReportTemplate
    title:         str
    description:   str
    audience:      ReportView
    sections:      Tuple[SectionSpec, ...]
    required_meta: Tuple[str, ...]
    finding_hint:  str = ''

    def required(self) -> Tuple[SectionKind, ...]:
        """
        The kinds that must be present, included and written.
        """

        return tuple(spec.kind for spec in self.sections if spec.required)

    def starter(self, kind: SectionKind) -> str:
        """
        The starter body of a kind in this template, '' for none.
        """

        return next((spec.body for spec in self.sections if spec.kind == kind), '')

    def hint(self, kind: SectionKind) -> str:
        """
        What to write in a section of a kind, '' for none.
        """

        if kind == SectionKind.FINDING:
            return self.finding_hint

        return next((spec.hint for spec in self.sections if spec.kind == kind), '')
