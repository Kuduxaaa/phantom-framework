"""
Confirmation of time-based findings.

A time-based check reports an injection because one request was slow. A
page that is simply slow to answer would be reported the same way. These
helpers decide a second time, from a control request that carries a
harmless value in place of the delaying payload: a real injection answers
the payload slowly and the control quickly, while a slow page answers both
slowly. The signature engine sends the two requests and keeps the finding
only when the delay follows the payload.
"""

from typing import Any, Dict, List, Optional
from urllib.parse import quote


CONFIRM_MARGIN = 3.0

CONFIRM_MIN = 4.0


def is_timing_signature(definition: Dict[str, Any]) -> bool:
    """
    Whether a signature decides a match by how long the answer took, so
    its findings are worth confirming with a control request.

    Args:
        definition: The parsed signature.

    Returns:
        True when any matcher evaluates the response `duration`.
    """

    def reads_duration(matchers: Optional[List[Dict[str, Any]]]) -> bool:
        for matcher in matchers or []:
            if matcher.get('type') == 'dsl':
                if any('duration' in str(expression) for expression in matcher.get('dsl', [])):
                    return True

        return False

    if reads_duration(definition.get('matchers')):
        return True

    return any(reads_duration(request.get('matchers')) for request in definition.get('requests', []))


def control_url(url: str, payload: Any) -> Optional[str]:
    """
    The matched URL with the delaying payload replaced by a harmless
    value, so the same endpoint can be timed without the injection.

    Args:
        url: The URL that matched.
        payload: The payload the match carried.

    Returns:
        A control URL, or None when the payload is not found in the URL
        (it went to a header or a body, or was encoded past recognition)
        and no control can be built.
    """

    if not payload:
        return None

    for needle in (str(payload), quote(str(payload), safe=''), quote(str(payload))):
        if needle and needle in url:
            candidate = url.replace(needle, '1', 1)

            if candidate != url:
                return candidate

    return None


def reproduced(with_payload: float, control: float) -> bool:
    """
    Whether the delay follows the payload: the payload request is slow and
    slower than the control by a clear margin.

    Args:
        with_payload: Seconds the payload request took.
        control: Seconds the control request took.

    Returns:
        True when the finding is confirmed.
    """

    return with_payload - control >= CONFIRM_MARGIN and with_payload >= CONFIRM_MIN
