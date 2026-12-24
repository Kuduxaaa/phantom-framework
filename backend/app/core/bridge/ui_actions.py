"""
The vocabulary of agent interface control (`docs/agents/ui-control.md`):
what an agent may open, highlight, select and navigate to, and the
outcomes it is told.

Every action only shows something; none sends, saves, deletes or
changes data on the agent's behalf.
"""

from typing import Dict, FrozenSet, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.core.agents.permissions import Resource


OPENABLE: FrozenSet[str] = frozenset({
    'flow', 'note', 'finding', 'report', 'report_section', 'comparison', 'repeater_tab', 'asset',
})

HIGHLIGHTABLE: FrozenSet[str] = frozenset({'flow', 'note', 'report_section'})

SELECTABLE: Dict[str, str] = {'history': 'flow'}

MAX_SELECT = 50

MAX_HIGHLIGHT = 500

NAVIGATION: Dict[str, Tuple[str, Resource]] = {
    'proxy/history':      ('proxy', Resource.HTTP_EVIDENCE),
    'proxy/intercept':    ('proxy', Resource.HTTP_EVIDENCE),
    'proxy/repeater':     ('proxy', Resource.WORKSPACE),
    'proxy/intruder':     ('proxy', Resource.TESTING),
    'proxy/comparer':     ('proxy', Resource.WORKSPACE),
    'proxy/decoder':      ('proxy', Resource.WORKSPACE),
    'proxy/timeline':     ('proxy', Resource.HTTP_EVIDENCE),
    'notes':              ('notes', Resource.NOTES),
    'notes/graph':        ('notes', Resource.NOTES),
    'findings':           ('findings', Resource.FINDINGS),
    'reports':            ('reports', Resource.REPORTS),
    'targets':            ('targets', Resource.ENGAGEMENT),
    'assets':             ('targets', Resource.WORKSPACE),
    'scans':              ('scans', Resource.ENGAGEMENT),
    'payloads':           ('payloads', Resource.PAYLOADS),
    'agent':              ('agent', Resource.BRIDGE),
    'settings/overview':  ('settings', Resource.ENGAGEMENT),
    'settings/agents':    ('settings', Resource.ENGAGEMENT),
    'settings/providers': ('settings', Resource.ENGAGEMENT),
    'settings/activity':  ('settings', Resource.ENGAGEMENT),
}
"""
Pages an agent may bring up, with the module they belong to and the
resource whose read grant it needs. Settings pages that create tokens,
change permissions or redaction are left out: showing them would invite
the user to act on an agent's suggestion.
"""

OUTCOMES = {
    'done':     'delivered',
    'declined': 'window_declined',
    'failed':   'window_declined',
    'timeout':  'no_window',
    'busy':     'no_window',
}


class UiRef(BaseModel):
    """
    The object an action is about.

    Attributes:
        kind: One of `OPENABLE`.
        id: Its id.
    """

    model_config = ConfigDict(extra='forbid')

    kind: str = Field(description='flow, note, finding, report, report_section, comparison, repeater_tab or asset.')
    id:   int = Field(ge=1, description='Object id.')

    @model_validator(mode='after')
    def openable(self) -> 'UiRef':
        """
        Refuse kinds the interface cannot open.

        Raises:
            ValueError: Not openable.
        """

        if self.kind not in OPENABLE:
            raise ValueError(f'{self.kind} cannot be opened in the interface')

        return self


class Highlight(BaseModel):
    """
    What to highlight once the object is open: the nth occurrence of a
    text, or a range of lines (1-based, inclusive), in what the user sees.

    Attributes:
        text: Text to find (matched case-insensitively on what is shown,
            so a masked value can only match its mask).
        occurrence: Which occurrence of `text` (1 is the first).
        line_start: First line of a range.
        line_end: Last line of a range (defaults to `line_start`).
        part: For requests: `request` or `response`.
    """

    model_config = ConfigDict(extra='forbid')

    text:       Optional[str] = Field(default=None, min_length=1, max_length=MAX_HIGHLIGHT)
    occurrence: int = Field(default=1, ge=1, le=1000)
    line_start: Optional[int] = Field(default=None, ge=1, le=1_000_000)
    line_end:   Optional[int] = Field(default=None, ge=1, le=1_000_000)
    part:       Optional[str] = Field(default=None, pattern='^(request|response)$')

    @model_validator(mode='after')
    def target(self) -> 'Highlight':
        """
        Require exactly one of a text or a line range.

        Raises:
            ValueError: Neither or both, or a reversed range.
        """

        if (self.text is None) == (self.line_start is None):
            raise ValueError('give either text or line_start')

        if self.line_end is not None and self.line_start is not None and self.line_end < self.line_start:
            raise ValueError('line_end is before line_start')

        if self.line_end is not None and self.line_start is None:
            raise ValueError('line_end needs line_start')

        return self
