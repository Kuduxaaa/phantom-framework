"""
The workspace context the interface publishes
(`docs/design/workspace-context.md`).

The interface sends one message per change over its WebSocket:

    {"op": "context", "window": "w-3f2a", "version": 7, "patch": {...}}
    {"op": "context", "window": "w-3f2a", "version": 8, "replace": {...}}

`replace` carries a whole `WorkspaceContext`; `patch` carries some of its
top-level parts, each replacing that part whole (null removes it). Every
part is bounded and holds references and light summaries only, never
full objects. `previous` is kept by the server, never sent.
"""

from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.bridge.refs import Ref


MAX_CONTEXT_BYTES = 32_000

MAX_FRAME_BYTES = 64_000

MAX_SELECTED_TEXT = 4_000

MAX_OPEN = 20

MAX_SELECTED = 100

MAX_VISIBLE = 50

MAX_KEYS = 20

MAX_SUMMARY_KEYS = 8

MAX_VALUE = 200

WINDOW_PATTERN = r'^[A-Za-z0-9_-]{1,64}$'

PARTS = ('module', 'page', 'open', 'selection', 'visible', 'filters', 'state')

Scalar = Union[bool, int, float, str, None]


def bounded_scalars(value: Dict[str, Any], keys: int, list_items: bool) -> Dict[str, Any]:
    """
    Check a flat mapping: few keys, short names, short scalar values (or
    short lists of them).

    Raises:
        ValueError: The mapping is too large or holds nested data.
    """

    if len(value) > keys:
        raise ValueError(f'at most {keys} keys')

    for key, item in value.items():
        if not isinstance(key, str) or not 0 < len(key) <= 40:
            raise ValueError('keys are 1 to 40 characters')

        items = item if list_items and isinstance(item, list) else [item]

        if len(items) > MAX_KEYS:
            raise ValueError(f'{key}: at most {MAX_KEYS} values')

        for scalar in items:
            if scalar is not None and not isinstance(scalar, (bool, int, float, str)):
                raise ValueError(f'{key}: values are text, numbers or booleans')

            if isinstance(scalar, str) and len(scalar) > MAX_VALUE:
                raise ValueError(f'{key}: values are at most {MAX_VALUE} characters')

    return value


class TextRange(BaseModel):
    """
    A character range inside the selected text's source.
    """

    model_config = ConfigDict(extra='forbid')

    start: int = Field(ge=0)
    end:   int = Field(ge=0)


class SelectedText(BaseModel):
    """
    Selected text with the object it was selected in.
    """

    model_config = ConfigDict(extra='forbid')

    text:   str = Field(min_length=1, max_length=MAX_SELECTED_TEXT)
    source: Ref
    range:  Optional[TextRange] = None


class Selection(BaseModel):
    """
    Selected objects and text.
    """

    model_config = ConfigDict(extra='forbid')

    refs: List[Ref] = Field(default_factory=list, max_length=MAX_SELECTED)
    text: Optional[SelectedText] = None


class VisibleItem(Ref):
    """
    One object on screen with a light summary (method, host, path,
    status; a title and severity; a heading).
    """

    summary: Dict[str, Scalar] = Field(default_factory=dict)

    @field_validator('summary')
    @classmethod
    def small_summary(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        """
        Bound the summary.
        """

        return bounded_scalars(value, MAX_SUMMARY_KEYS, False)


class Visible(BaseModel):
    """
    What is on screen: the first visible objects and the size of the list
    they belong to.
    """

    model_config = ConfigDict(extra='forbid')

    items: List[VisibleItem] = Field(default_factory=list, max_length=MAX_VISIBLE)
    total: Optional[int] = Field(default=None, ge=0)


class WorkspaceContext(BaseModel):
    """
    What the user is looking at in one window.
    """

    model_config = ConfigDict(extra='forbid')
    module:    Optional[str] = Field(default=None, max_length=40, pattern=r'^[a-z_-]+$')
    page:      Optional[str] = Field(default=None, max_length=80, pattern=r'^[a-z0-9_/-]+$')
    open:      List[Ref] = Field(default_factory=list, max_length=MAX_OPEN)
    selection: Optional[Selection] = None
    visible:   Optional[Visible] = None
    filters:   Dict[str, Union[Scalar, List[Scalar]]] = Field(default_factory=dict)
    state:     Dict[str, Scalar] = Field(default_factory=dict)

    @field_validator('filters')
    @classmethod
    def small_filters(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        """
        Bound the filters.
        """

        return bounded_scalars(value, MAX_KEYS, True)

    @field_validator('state')
    @classmethod
    def small_state(cls, value: Dict[str, Any]) -> Dict[str, Any]:
        """
        Bound the page state.
        """

        return bounded_scalars(value, MAX_KEYS, False)


class ContextOp(BaseModel):
    """
    One context message from the interface.
    """

    model_config = ConfigDict(extra='forbid')

    op:      Literal['context']
    window:  str = Field(pattern=WINDOW_PATTERN)
    version: int = Field(ge=1)
    patch:   Optional[Dict[str, Any]] = None
    replace: Optional[WorkspaceContext] = None

    @model_validator(mode='after')
    def one_change(self) -> 'ContextOp':
        """
        Exactly one of `patch` and `replace`, and a patch names known
        parts only.

        Raises:
            ValueError: Neither or both, or an unknown part.
        """

        if (self.patch is None) == (self.replace is None):
            raise ValueError('send exactly one of patch and replace')

        unknown = set(self.patch or {}) - set(PARTS)

        if unknown:
            raise ValueError(f'unknown context parts: {", ".join(sorted(unknown))}')

        return self
