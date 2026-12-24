"""
Capture filter: which finished exchanges are recorded in history.

The filter never changes traffic; an exchange that is not recorded is
still relayed. Checks run in this order and the first one that rejects
gives the reason:

1. `in_scope_only`: the host must be in the workspace scope (`out_of_scope`);
2. `exclude_static`: static assets under the preset (`static`);
3. rules, with intercept semantics: a matching enabled exclude rule
   rejects (`excluded`); when enabled include rules exist, one of them
   must match (`not_included`).

An exchange that was held in intercept is always recorded: the user
looked at it on purpose.
"""

from dataclasses import dataclass
from typing import Literal, Optional, Tuple

from app.core.capture.preset import is_static
from app.core.capture.rules import CaptureRule, CaptureSample


SkipReason = Literal['out_of_scope', 'static', 'excluded', 'not_included']


@dataclass(frozen=True)
class CaptureFilter:
    """
    Immutable capture filter.

    Attributes:
        in_scope_only: Record only hosts in the workspace scope.
        exclude_static: Skip static assets (`app.core.capture.preset`).
        rules: Include and exclude rules, in display order.
    """

    in_scope_only:  bool = False
    exclude_static: bool = False
    rules:          Tuple[CaptureRule, ...] = ()

    @property
    def records_everything(self) -> bool:
        """
        Whether the filter can never reject an exchange.

        Returns:
            True with no option on and no enabled rule.
        """

        return not self.in_scope_only and not self.exclude_static and not any(rule.enabled for rule in self.rules)

    def skip_reason(self, sample: CaptureSample, in_scope: bool, intercepted: bool = False) -> Optional[SkipReason]:
        """
        Why an exchange is not recorded.

        Args:
            sample: Exchange parts.
            in_scope: The host is in the workspace scope.
            intercepted: A side of the exchange was held in intercept.

        Returns:
            The reason, or None when the exchange is recorded.
        """

        if intercepted or self.records_everything:
            return None

        if self.in_scope_only and not in_scope:
            return 'out_of_scope'

        if self.exclude_static and is_static(sample.path, sample.mime):
            return 'static'

        enabled = [rule for rule in self.rules if rule.enabled]

        if any(rule.matches(sample) for rule in enabled if rule.action == 'exclude'):
            return 'excluded'

        includes = [rule for rule in enabled if rule.action == 'include']

        if includes and not any(rule.matches(sample) for rule in includes):
            return 'not_included'

        return None


RECORD_ALL = CaptureFilter()
