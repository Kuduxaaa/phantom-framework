"""
The briefing benchmark: is the model that tests one hypothesis told what
the scan knows about that address?

Each turn of the research is a conversation of its own, so what its brief
leaves out the model does not know, and what the brief calls "none" it
takes for none. Each case is what earlier stages found on a made-up
application, the address a hypothesis is about, and which of the finds
belong to it. The brief is built by the real code (`Work.test_material`)
and searched for them; no model and no network take part.

- A find that belongs to the address and is not in the brief is missed.
- A find of another address is noise: it costs tokens and attention.
- A list that says there is nothing, although the scan found something, is
  a false statement to the model, and counted apart.

What belongs to an address is written down with each case and not worked
out, so the code under test does not define its own answer.
"""

from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Dict, List, Sequence, Tuple

from app.engines.base import ScanContext
from app.runtime.research.work import Work


KINDS = {
    'forms':              'Forms on this endpoint',
    'parameter_values':   'Parameter values seen',
    'reflection_results': 'Parameters that reflected input',
    'timing_baselines':   'Normal response times',
    'path_points':        'Path segments that look injectable',
    'json_points':        'JSON request surfaces',
    'xml_points':         'XML request surfaces',
    'form_defaults':      'Form defaults the crawler inferred',
}
"""
What a brief lists, and the words its list starts with.
"""

BASE = 'http://app.test'


@dataclass(frozen=True)
class Find:
    """
    One thing an earlier stage found.

    Attributes:
        kind: Which list it is in.
        place: Its path, as that stage writes it.
        mark: Text that is in the brief only if this find is.
        belongs: Whether it is about the hypothesis's address.
    """

    kind:    str
    place:   str
    mark:    str
    belongs: bool

    def row(self) -> Dict[str, Any]:
        """
        The find in the shape its stage publishes.
        """

        return {
            'forms':              {'method': 'POST', 'path': self.place, 'inputs': [self.mark]},
            'parameter_values':   {'method': 'GET', 'path': self.place, 'parameter': 'p', 'value': self.mark},
            'reflection_results': {'method': 'GET', 'url': f'{BASE}{self.place}', 'parameter': self.mark, 'result': 'markup', 'meaning': 'It adds markup.'},
            'timing_baselines':   {'method': 'GET', 'url': f'{BASE}{self.place}?{self.mark}=1', 'parameter': self.mark, 'elapsed': 0.042},
            'path_points':        {'method': 'GET', 'template': self.place, 'parameter': 'path2', 'value': self.mark},
            'json_points':        {'method': 'POST', 'path': self.place, 'body': {self.mark: 1}},
            'xml_points':         {'method': 'POST', 'path': self.place, 'body': f'<{self.mark}/>'},
            'form_defaults':      {'method': 'POST', 'path': self.place, 'defaults': {self.mark: 'go'}},
        }[self.kind]


@dataclass(frozen=True)
class BriefCase:
    name:  str
    path:  str
    finds: Tuple[Find, ...]


@dataclass(frozen=True)
class Briefed:
    """
    What one brief told.

    Attributes:
        missed: Marks that belong and are not there.
        noise: Marks that do not belong and are there.
        denied: Lists that say "none" although the scan found something
            that belongs there.
    """

    name:   str
    due:    int
    missed: Tuple[str, ...]
    noise:  Tuple[str, ...]
    denied: Tuple[str, ...]
    size:   int


@dataclass(frozen=True)
class BriefCard:
    briefs: Tuple[Briefed, ...] = field(default_factory=tuple)

    def to_json(self) -> Dict[str, Any]:
        due = sum(item.due for item in self.briefs)
        told = due - sum(len(item.missed) for item in self.briefs)
        noise = sum(len(item.noise) for item in self.briefs)

        return {
            'due':       due,
            'told':      told,
            'recall':    round(told / due, 3) if due else None,
            'noise':     noise,
            'precision': round(told / (told + noise), 3) if told + noise else None,
            'denied':    sum(len(item.denied) for item in self.briefs),
            'size':      sum(item.size for item in self.briefs),
            'cases':     [{**item.__dict__, 'missed': list(item.missed), 'noise': len(item.noise), 'denied': list(item.denied)} for item in self.briefs],
        }


def finds(kinds: Sequence[str], place: str, name: str, belongs: bool) -> List[Find]:
    return [Find(kind, place, f'{name}_{kind[:5]}{"_due" if belongs else "_not"}', belongs) for kind in kinds]


def elsewhere(count: int, kinds: Sequence[str], pattern: str = '/section-{}/page') -> List[Find]:
    return [item for number in range(count) for item in finds(kinds, pattern.format(number), f'other{number}', False)]


PLAIN = ('forms', 'parameter_values', 'reflection_results', 'timing_baselines', 'form_defaults')

BODIES = ('json_points', 'xml_points')

CASES: Tuple[BriefCase, ...] = (
    BriefCase('small_shop', '/search', (*finds(PLAIN, '/search', 'search', True), *elsewhere(5, PLAIN))),
    # The crawler reached the page late, as it does on any larger site.
    BriefCase('found_late', '/reports/export', (*elsewhere(100, PLAIN), *finds(PLAIN, '/reports/export', 'export', True))),
    BriefCase('api_found_late', '/api/transfer', (*elsewhere(40, BODIES, '/api/op{}'), *finds(BODIES, '/api/transfer', 'transfer', True))),
    # A route that takes an id: the crawler writes it as a template, and saw
    # the form on another record of the same route.
    BriefCase('one_record', '/orders/1042', (
        *finds(('path_points',), '/orders/{{payload}}', 'order', True), *finds(PLAIN, '/orders/1007', 'order', True),
        *finds(('path_points',), '/tickets/{{payload}}', 'ticket', False), *elsewhere(5, PLAIN),
    )),
    # Every address contains the front page's path.
    BriefCase('front_page', '/', (*finds(PLAIN, '/', 'front', True), *elsewhere(12, PLAIN))),
    BriefCase('front_page_form', '/profile', (*finds(PLAIN, '/', 'front', False), *finds(PLAIN, '/profile', 'profile', True), *elsewhere(3, PLAIN))),
    BriefCase('like_names', '/user', (*finds(PLAIN, '/users', 'users', False), *finds(PLAIN, '/user-export', 'usersexport', False), *finds(PLAIN, '/user', 'user', True))),
    # A body that mentions the path is not a request to it.
    BriefCase('named_in_a_body', '/cart', (
        Find('json_points', '/log', 'visited=/cart', False), *finds(BODIES, '/cart', 'cart', True), *elsewhere(3, BODIES, '/op{}'),
    )),
    BriefCase('trailing_slash', '/account/', (*finds(PLAIN, '/account', 'account', True), *elsewhere(4, PLAIN))),
    BriefCase('nothing_known', '/hidden', tuple(elsewhere(6, PLAIN))),
)


AREAS = ('account', 'admin', 'billing', 'files', 'reports')

PAGES = ('create', 'export', 'history', 'preview', 'settings', 'share')


def section(text: str, kind: str) -> str:
    """
    One list of a brief.
    """

    return next((part for part in text.split('\n\n') if part.strip().startswith(KINDS[kind])), '')


async def told(case: BriefCase) -> Briefed:
    """
    Build one brief and compare it with what belongs in it.
    """

    context = ScanContext(scan_id=1, base_url=BASE, config={}, http=SimpleNamespace())

    for item in case.finds:
        if item.kind == 'json_points':
            context.inputs.setdefault('json_points', []).append(item.row())
        else:
            context.publish(item.kind, [item.row()])

    work = Work.__new__(Work)
    work.context = context
    text = await work.test_material(f'{BASE}{case.path}')
    lists = {kind: section(text, kind) for kind in KINDS}
    due = [item for item in case.finds if item.belongs]

    return Briefed(
        name   = case.name,
        due    = len(due),
        missed = tuple(item.mark for item in due if item.mark not in lists[item.kind]),
        noise  = tuple(item.mark for item in case.finds if not item.belongs and item.mark in lists[item.kind]),
        denied = tuple(sorted({item.kind for item in due if '- none' in lists[item.kind]})),
        size   = len(text),
    )


def crowded() -> ScanContext:
    """
    A site with one route of many records and many routes of one page, as
    the crawler hands it over: the records come first.
    """

    context = ScanContext(scan_id=1, base_url=BASE, config={}, http=SimpleNamespace())
    routes = [f'/{area}/{page}' for area in AREAS for page in PAGES]
    context.publish('endpoints', [f'/articles/{number}?ref={{{{payload}}}}' for number in range(1, 301)] + [f'{place}?q={{{{payload}}}}' for place in routes])
    context.publish('forms', [{'method': 'POST', 'path': f'/articles/{number}', 'inputs': ['comment']} for number in range(1, 301)] + [{'method': 'POST', 'path': place, 'inputs': ['name']} for place in routes])

    return context


async def overview() -> Tuple[int, int, int]:
    """
    How much of a crowded site the first brief of a scan tells.

    Returns:
        The routes with inputs and those with forms it names, and how many
        there are of each.
    """

    class Session:
        async def __aenter__(self) -> 'Session':
            return self

        async def __aexit__(self, *_: Any) -> None:
            return None

        async def execute(self, _query: Any) -> Any:
            return SimpleNamespace(scalars=lambda: [], all=lambda: [])

    work = Work.__new__(Work)
    work.context, work.sessions, work.site = crowded(), Session, SimpleNamespace(scan_id=1, url=BASE)
    parts = (await work.material()).split('\n\n')
    names = [f'/{area}/{page}' for area in AREAS for page in PAGES] + ['/articles/']
    inputs, forms = (next(part for part in parts if heading in part) for heading in ('Addresses and inputs the crawler saw', 'Forms the crawler found'))

    return sum(name in inputs for name in names), sum(name in forms for name in names), len(names)


async def run_briefs(cases: Sequence[BriefCase] = CASES) -> BriefCard:
    return BriefCard(tuple([await told(case) for case in cases]))


def render(card: BriefCard) -> str:
    data = card.to_json()
    lines = [
        f'Told {data["told"]} of {data["due"]} finds that belong (recall {data["recall"]}), {data["noise"]} that do not (precision {data["precision"]}), '
        f'{data["denied"]} lists wrongly said "none", {data["size"]} characters.', '',
        '| case | due | missed | noise | wrongly "none" | characters |', '|---|---|---|---|---|---|',
    ]
    lines += [f'| {item["name"]} | {item["due"]} | {len(item["missed"])} | {item["noise"]} | {len(item["denied"])} | {item["size"]} |' for item in data['cases']]

    return '\n'.join(lines)
