"""
Intruder as pure logic (`docs/guides/intruder.md`).

| Module | Concern |
|---|---|
| `template` | `§` markers, escaping, positions and rendering |
| `autopos` | Position suggestions (path ids, query, form, JSON, cookie values) |
| `request` | Rendered bytes to an HTTP request; destination and Host |
| `sources` | Payload sources: collection, inline list, numbers, null |
| `processing` | Ordered processing steps applied to payloads |
| `strategies` | Sniper, battering ram, pitchfork, cluster bomb as lazy generators |
| `matchers` | Grep matchers with bounded regex |
| `options` | Run options and their ranges |
| `plan` | A stored configuration compiled and validated |
| `estimate` | Totals, warnings, problems and quotas |
| `limits` | Fixed bounds and quotas |

Nothing here touches the network or the database.
"""

from app.core.intruder.autopos import Suggestion, suggest
from app.core.intruder.estimate import Estimate, Quota, blocking, estimate
from app.core.intruder.matchers import MatchSample, Matcher, evaluate
from app.core.intruder.options import RunOptions
from app.core.intruder.plan import SHARED, AttackPlan, PayloadSet, PlanError, build_plan
from app.core.intruder.processing import ProcessingError, process
from app.core.intruder.request import Endpoint, OutgoingRequest, RequestError, build_request, parse_request
from app.core.intruder.sources import CollectionSource
from app.core.intruder.strategies import STRATEGIES
from app.core.intruder.marking import char_spans, escape, mark
from app.core.intruder.template import Position, Template, TemplateError, parse_template, render


__all__ = [
    'SHARED',
    'STRATEGIES',
    'AttackPlan',
    'CollectionSource',
    'Endpoint',
    'Estimate',
    'MatchSample',
    'Matcher',
    'OutgoingRequest',
    'PayloadSet',
    'PlanError',
    'Position',
    'ProcessingError',
    'Quota',
    'RequestError',
    'RunOptions',
    'Suggestion',
    'Template',
    'TemplateError',
    'blocking',
    'build_plan',
    'build_request',
    'char_spans',
    'escape',
    'estimate',
    'evaluate',
    'mark',
    'parse_request',
    'parse_template',
    'process',
    'render',
    'suggest',
]
