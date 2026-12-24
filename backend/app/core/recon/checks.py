"""
What a recon step concluded about one thing, in words a person can act on.
"""

from dataclasses import asdict, dataclass
from typing import Any, Dict, Literal, Optional


State = Literal['ok', 'info', 'warn', 'bad', 'unknown']


@dataclass(frozen=True)
class Check:
    """
    One conclusion.

    Attributes:
        id: Stable within a run, e.g. `dns.dmarc`.
        title: What was found.
        state: `ok`; `info` (worth knowing); `warn` and `bad` (an issue
            that can be recorded as a finding); `unknown` when the question
            got no answer, which is never reported as missing.
        text: Why, with the evidence.
        severity: Severity of the finding it would become.
        cwe: Its weakness, if one fits.
        fix: What to do about it.
        url: Address the finding would name.
        suspected: A lead that still needs proof.
    """

    id:        str
    title:     str
    state:     State
    text:      str = ''
    severity:  str = 'info'
    cwe:       Optional[str] = None
    fix:       Optional[str] = None
    url:       Optional[str] = None
    suspected: bool = False

    def record(self) -> Dict[str, Any]:
        return {**asdict(self), 'finding_id': None}
