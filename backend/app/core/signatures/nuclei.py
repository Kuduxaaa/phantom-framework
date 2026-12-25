"""
Nuclei HTTP templates as Phantom signatures.

The two formats look alike and mean different things in places: Nuclei's
`Hostname` has the port, its patterns are Go's, a block follows no
redirects unless it says so, a random value stays the same for a whole
template. `convert` writes a template out in Phantom's terms so that it
asks and matches the same. What cannot be said exactly is refused with
the reason; a template is never imported to do less than it promises.
"""

import random
import re
import string

from dataclasses import dataclass, field
from math import prod
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple

import yaml

from app.core.signatures.compiler import compile_signature
from app.core.signatures.dsl import MAX_EARLIER
from app.core.signatures.expressions import (
    FUNCTIONS,
    HEADER_NAMES,
    RESPONSE_NAMES,
    ExpressionError,
    as_number,
    as_text,
    evaluate,
    parse,
    portable_regex,
    used,
)
from app.core.signatures.parser import SignatureParser


PLACEHOLDER = re.compile(r'\{\{(.*?)\}\}', re.DOTALL)

CONTEXT = {
    'BaseURL':        '{{BaseURL}}',
    'RootURL':        '{{RootURL}}',
    'Hostname':       '{{Host}}',
    'Host':           '{{Hostname}}',
    'Port':           '{{Port}}',
    'Path':           '{{Path}}',
    'Scheme':         '{{Scheme}}',
    'interactsh-url': '{{interactsh-url}}',
}
"""
Names of the target in a Nuclei template and what they are called here.
"""

OTHER_PROTOCOLS = ('dns', 'network', 'tcp', 'ssl', 'headless', 'file', 'code', 'javascript', 'websocket', 'whois', 'workflows')

TEMPLATE_KEYS: FrozenSet[str] = frozenset({'id', 'info', 'variables', 'constants', 'http', 'requests', 'stop-at-first-match'})

BLOCK_KEYS: FrozenSet[str] = frozenset({
    'method', 'path', 'raw', 'headers', 'body', 'payloads', 'attack', 'redirects', 'host-redirects', 'max-redirects',
    'matchers', 'matchers-condition', 'extractors', 'stop-at-first-match',
})

IGNORED_KEYS: FrozenSet[str] = frozenset({
    'id', 'name', 'threads', 'max-size', 'cookie-reuse', 'read-all', 'skip-variables-check', 'metadata', 'req-condition',
    'disable-path-automerge',
})
"""
Settings of a block that change how fast it runs, not what it finds.
`req-condition` only makes numbered names available, which Phantom's
conditions always have.
"""

PARTS = {
    'body': 'body', 'header': 'header', 'headers': 'header', 'all_headers': 'header', 'all': 'all', 'raw': 'all', 'response': 'all',
    'interactsh_protocol': 'interactsh_protocol', 'interactsh_request': 'interactsh_request',
}

EARLIER_NAMES: FrozenSet[str] = (RESPONSE_NAMES | HEADER_NAMES) - {'all', 'raw', 'response'}

CALLBACK_NAMES: FrozenSet[str] = frozenset({'interactsh_protocol', 'interactsh_request'})

DISTURBING: FrozenSet[str] = frozenset({'intrusive', 'dos', 'bruteforce', 'brute-force', 'fuzz', 'fuzzing', 'creds-stuffing', 'default-login'})
"""
Tags of templates that change, lock or load a target. They are imported
turned off.
"""

MANY_REQUESTS = 200

DUMPER = getattr(yaml, 'CSafeDumper', yaml.SafeDumper)


class Refused(ValueError):
    """
    A template Phantom cannot run as written.

    Attributes:
        detail: What in the template, for the one who looks closer.
    """

    def __init__(self, reason: str, detail: str = ''):
        super().__init__(reason)

        self.detail = detail


@dataclass(frozen=True)
class Converted:
    """
    A template in Phantom's terms.

    Attributes:
        identifier: Its id.
        template: The signature as YAML.
        definition: The compiled signature.
        requests: Requests it sends to a target.
        quiet: Whether it should start turned off.
    """

    identifier: str
    template:   str
    definition: Dict[str, Any]
    requests:   int
    quiet:      bool


@dataclass
class Values:
    """
    What the placeholders of one template stand for.

    Attributes:
        constants: Names with a value known before anything is sent.
        inline: Names whose value depends on the target.
        payloads: Payload names of the block being read.
        functions: Functions a placeholder may call.
        asked: The highest request number a condition asks about.
    """

    constants: Dict[str, Any]
    functions: Dict[str, Callable[..., Any]]
    inline:    Dict[str, str] = field(default_factory=dict)
    payloads:  Set[str] = field(default_factory=set)
    asked:     int = 0

    def fill(self, text: Any, change: Callable[[str], str] = str) -> str:
        """
        The text with every placeholder worked out or renamed.

        Args:
            text: Text of the template.
            change: Applied to each value put in, such as an escape.

        Raises:
            Refused: A placeholder has no value here.
        """

        def value(match: re.Match) -> str:
            inner = match.group(1).strip()

            if inner in CONTEXT:
                return CONTEXT[inner]

            if inner in self.payloads:
                return f'{{{{{inner}}}}}'

            if inner in self.inline:
                return self.inline[inner]

            if re.fullmatch(r'randstr(_\w+)?', inner) and inner not in self.constants:
                self.constants[inner] = self.functions['rand_base'](16)

            try:
                return change(as_text(evaluate(parse(inner), self.constants, self.functions)))

            except ExpressionError as error:
                raise Refused('Uses a function or value Phantom does not have', f'{{{{{inner[:80]}}}}}: {error}') from error

        return PLACEHOLDER.sub(value, re.sub(r'§([\w-]+)§', r'{{\1}}', as_text(text)))


def steady_random(seed: str) -> Dict[str, Callable[..., Any]]:
    """
    Nuclei's random functions, giving a template the same values on every
    import, so importing it again changes nothing.
    """

    source = random.Random(seed)

    def picked(letters: str) -> Callable[..., str]:
        return lambda length, *_rest: ''.join(source.choices(letters, k=min(int(as_number(length)), 1_000)))

    return {
        **FUNCTIONS,
        'rand_base':              picked(string.ascii_letters + string.digits),
        'rand_char':              lambda *_rest: source.choice(string.ascii_letters),
        'rand_int':               lambda low=0, high=2_147_483_647: source.randint(int(as_number(low)), int(as_number(high))),
        'rand_text_alpha':        picked(string.ascii_letters),
        'rand_text_alphanumeric': picked(string.ascii_letters + string.digits),
        'rand_text_numeric':      picked(string.digits),
    }


def listed(value: Any) -> List[Any]:
    return [] if value is None else value if isinstance(value, list) else [value]


def quoted(text: str) -> str:
    changed = text.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\r', '\\r').replace('\t', '\\t')

    return f'"{changed}"'


def read_values(data: Dict[str, Any]) -> Values:
    values = Values(constants={}, functions=steady_random(str(data.get('id'))))

    for name, text in {**(data.get('constants') or {}), **(data.get('variables') or {})}.items():
        filled = values.fill(text)

        if '{{' in filled:
            values.inline[str(name)] = filled
        else:
            values.constants[str(name)] = filled

    return values


def settled(text: Any, values: Values, change: Callable[[str], str] = str) -> str:
    """
    Text a matcher looks for. It is the same for every request, so it
    cannot hold a payload or anything of the target.
    """

    filled = values.fill(text, change)
    names = {*CONTEXT.values(), *(f'{{{{{name}}}}}' for name in values.payloads)}

    if any(name in filled for name in names):
        raise Refused('Looks for the payload or the target in the answer', filled[:120])

    return filled


def checked_pattern(text: Any, part: str, values: Values) -> str:
    try:
        return portable_regex(settled(text, values, re.escape), ignore_case=part in ('header', 'all'))

    except ExpressionError as error:
        raise Refused('Uses a pattern Phantom reads differently', str(error)) from error


def numbered(name: str) -> Tuple[str, int]:
    """
    `status_code_2` as its name and the request it asks about; 0 for the
    answer being matched.
    """

    base, _, number = name.rpartition('_')

    return (base, int(number)) if number.isdigit() and base in EARLIER_NAMES else (name, 0)


def checked_condition(text: Any, values: Values) -> str:
    """
    An expression of a `dsl` matcher that is sure to be evaluated.
    """

    condition = settled(text, values)

    try:
        tree = parse(condition)
        names, functions = used(tree)
        asked = {numbered(name) for name in names}
        values.asked = max([values.asked, *(number for _name, number in asked)])
        unknown = {name for name, _number in asked} - RESPONSE_NAMES - HEADER_NAMES - CALLBACK_NAMES - set(values.constants)

        if unknown or functions - set(FUNCTIONS):
            raise ExpressionError(', '.join(sorted(unknown | (functions - set(FUNCTIONS)))) + ' is not known')

        check_patterns(tree)

    except ExpressionError as error:
        raise Refused('Uses a condition Phantom cannot evaluate', f'{condition[:120]}: {error}') from error

    if 'interactsh_protocol' in names and 'http' not in condition:
        raise Refused('Waits for a DNS callback; Phantom receives HTTP ones')

    return condition


def check_patterns(node: Tuple) -> None:
    if node[0] == 'call' and node[1] == 'regex' and node[2] and node[2][0][0] == 'value':
        portable_regex(as_text(node[2][0][1]))

    if node[0] == 'binary' and node[1] in ('=~', '!~') and node[3][0] == 'value':
        portable_regex(as_text(node[3][1]))

    for part in node[1:]:
        for child in part if isinstance(part, list) else [part]:
            if isinstance(child, tuple):
                check_patterns(child)


def convert_matcher(matcher: Dict[str, Any], values: Values) -> Dict[str, Any]:
    kind = matcher.get('type', 'word')
    condition = str(matcher.get('condition', 'or')).lower()
    written = str(matcher.get('part') or 'body')
    part = PARTS.get(written)
    made: Dict[str, Any] = {'type': kind}

    if matcher.get('encoding'):
        raise Refused('Uses a matcher setting Phantom does not have', 'encoding')

    if matcher.get('internal'):
        raise Refused('Passes values from one step to the next', 'an internal matcher')

    if matcher.get('name'):
        made['name'] = str(matcher['name'])

    if matcher.get('negative'):
        made['negative'] = True

    if condition != 'or':
        made['condition'] = condition

    if kind == 'dsl':
        return {**made, 'dsl': [checked_condition(text, values) for text in listed(matcher.get('dsl'))]}

    if kind == 'status':
        return {**made, 'status': [int(as_number(code)) for code in listed(matcher.get('status'))]}

    if kind in ('word', 'regex') and written in HEADER_NAMES:
        if kind == 'word':
            checks = [f'contains({written}, {quoted(settled(word, values))})' for word in listed(matcher.get('words'))]
        else:
            checks = [f'regex({quoted(settled(text, values, re.escape))}, {written})' for text in listed(matcher.get('regex'))]

        return {**made, 'type': 'dsl', 'dsl': [checked_condition(check, values) for check in checks]}

    if part is None:
        raise Refused('Looks at a part of the answer Phantom does not have', written)

    if part != 'body':
        made['part'] = part

    if kind == 'word':
        words = [settled(word, values) for word in listed(matcher.get('words'))]

        if part == 'interactsh_protocol' and 'http' not in [word.lower() for word in words]:
            raise Refused('Waits for a DNS callback; Phantom receives HTTP ones')

        return {**made, 'words': words, **({'case-insensitive': True} if matcher.get('case-insensitive') or part in ('header', 'all') else {})}

    if kind == 'regex':
        return {**made, 'regex': [checked_pattern(text, part, values) for text in listed(matcher.get('regex'))]}

    if kind == 'size':
        return {**made, 'size': [int(as_number(size)) for size in listed(matcher.get('size'))]}

    if kind == 'binary' and (condition == 'or' or len(listed(matcher.get('binary'))) == 1):
        if any(byte > 127 for text in listed(matcher.get('binary')) for byte in bytes.fromhex(str(text))):
            raise Refused('Looks for bytes that are not text')

        return {**made, 'binary': [str(text) for text in listed(matcher.get('binary'))]}

    raise Refused('Uses a matcher Phantom does not have', str(kind))


def convert_extractor(extractor: Dict[str, Any], values: Values) -> Optional[Dict[str, Any]]:
    """
    An extractor in Phantom's terms; None when it cannot be written here.
    It only adds to the evidence, so the template works without it.
    """

    if extractor.get('internal'):
        raise Refused('Passes values from one step to the next', str(extractor.get('name') or 'an internal extractor'))

    kind = extractor.get('type', 'regex')
    part = PARTS.get(str(extractor.get('part') or 'body'))
    made: Dict[str, Any] = {'type': kind, **({'name': str(extractor['name'])} if extractor.get('name') else {})}

    if kind == 'kval':
        return {**made, 'kval': [str(name).replace('_', '-') for name in listed(extractor.get('kval'))]}

    if part is None or part in CALLBACK_NAMES:
        return None

    if part != 'body':
        made['part'] = part

    if kind == 'regex':
        return {**made, 'group': int(extractor.get('group') or 0), 'regex': [checked_pattern(text, part, values) for text in listed(extractor.get('regex'))]}

    if kind == 'json':
        paths = [str(path) for path in listed(extractor.get('json'))]

        return {**made, 'json': [path.lstrip('.') for path in paths]} if all(re.fullmatch(r'\.[\w-]+(\.[\w-]+)*', path) for path in paths) else None

    if kind == 'xpath':
        attribute = f'/@{extractor["attribute"]}' if extractor.get('attribute') else ''

        return {**made, 'xpath': [f'{path}{attribute}' for path in listed(extractor.get('xpath'))]}

    return None


def convert_path(text: Any, values: Values) -> str:
    path = values.fill(text)
    prefix = next((start for start in ('{{BaseURL}}', '{{RootURL}}', '{{Scheme}}://{{Host}}') if path.startswith(start)), None)

    if prefix is None:
        raise Refused('Sends requests somewhere else than to the target', path[:120])

    rest = path[len(prefix):] or '/'

    if rest[0] not in '/?':
        raise Refused('Sends requests to another port than the target', path[:120])

    rest = rest if rest[0] == '/' else f'/{rest}'

    return rest if prefix == '{{BaseURL}}' else f'{{{{RootURL}}}}{rest}'


def convert_raw(text: Any, values: Values) -> str:
    lines = as_text(text).replace('\r\n', '\n').lstrip('\n').split('\n')

    while lines and lines[0].startswith('@'):
        if not lines[0].startswith('@timeout'):
            raise Refused('Uses a raw request setting Phantom does not have', lines[0][:80])

        lines.pop(0)

    lines = [line for number, line in enumerate(lines) if '' in lines[:number] or not line.lower().startswith('content-length:')]
    raw = values.fill('\n'.join(lines)).rstrip('\n')
    first = raw.split('\n', 1)[0].split(' ')

    if len(first) < 2 or not first[1].startswith(('/', '{{BaseURL}}', '{{RootURL}}')):
        raise Refused('Sends requests that are not valid HTTP', first[0][:80])

    return raw if '\n\n' in raw else f'{raw}\n\n'


def convert_block(block: Dict[str, Any], values: Values) -> Tuple[Dict[str, Any], int]:
    """
    A request block, and how many requests it sends.
    """

    extra = [str(key) for key in block if key not in BLOCK_KEYS | IGNORED_KEYS and block[key] not in (None, False)]

    if extra:
        raise Refused('Uses a request setting Phantom does not have', ', '.join(extra))

    payloads = block.get('payloads') or {}
    attack = str(block.get('attack') or 'batteringram')

    if not isinstance(payloads, dict) or any(not isinstance(items, list) for items in payloads.values()):
        raise Refused('Reads payloads from a file that is not part of the template')

    if len(payloads) > 1 and attack == 'batteringram':
        raise Refused('Combines payload lists in a way Phantom does not have')

    values.payloads = {str(name) for name in payloads}
    made: Dict[str, Any] = {}

    if block.get('raw'):
        made['raw'] = [convert_raw(text, values) for text in listed(block['raw'])]
    else:
        made['method'] = str(block.get('method') or 'GET').upper()
        made['path'] = [convert_path(path, values) for path in listed(block.get('path'))]

    if block.get('headers'):
        made['headers'] = {str(name): values.fill(value) for name, value in block['headers'].items()}

    if block.get('body'):
        made['body'] = values.fill(block['body'])

    if payloads:
        made['attack'] = attack
        made['payloads'] = {str(name): [values.fill(item) for item in items] for name, items in payloads.items()}

    made['redirects'] = bool(block.get('redirects') or block.get('host-redirects'))

    if made['redirects'] and block.get('max-redirects'):
        made['max-redirects'] = int(as_number(block['max-redirects']))

    if block.get('stop-at-first-match'):
        made['stop-at-first-match'] = True

    matchers = [convert_matcher(matcher, values) for matcher in block.get('matchers') or []]
    extractors = [made_one for item in block.get('extractors') or [] if (made_one := convert_extractor(item, values)) is not None]

    if not matchers and block.get('extractors'):
        matchers = [{name: value for name, value in item.items() if name in ('type', 'part', 'regex')} for item in extractors if item['type'] == 'regex']

        if not matchers:
            raise Refused('Only reads values and has nothing to match')

    if matchers:
        made['matchers-condition'] = str(block.get('matchers-condition') or 'or').lower()
        made['matchers'] = matchers

    if extractors:
        made['extractors'] = extractors

    lists = [len(items) for items in payloads.values()] or [1]
    rounds = prod(lists) if attack == 'clusterbomb' else min(lists)

    return made, len(made.get('raw') or made['path']) * rounds


def details(info: Dict[str, Any]) -> Dict[str, Any]:
    """
    What a template says about itself, in Phantom's fields.
    """

    classification = info.get('classification') or {}
    severity = str(info.get('severity') or 'info').lower()
    tags = info.get('tags') or []
    tags = tags if isinstance(tags, list) else str(tags).split(',')
    about = {
        'cve-id':       next((str(item).upper() for item in listed(classification.get('cve-id'))), None),
        'cwe-id':       next((str(item).upper() for item in str(classification.get('cwe-id') or '').split(',') if item), None),
        'cvss-score':   classification.get('cvss-score'),
        'cvss-metrics': classification.get('cvss-metrics'),
        'remediation':  info.get('remediation'),
    }

    return {
        'name':        str(info.get('name') or '')[:255],
        'author':      ', '.join(str(item) for item in listed(info.get('author')))[:100] or None,
        'severity':    severity if severity in ('info', 'low', 'medium', 'high', 'critical') else 'info',
        'description': str(info.get('description') or '').strip() or None,
        'tags':        list(dict.fromkeys([str(tag).strip().lower() for tag in tags if str(tag).strip()] + ['nuclei'])),
        'references':  [str(item) for item in listed(info.get('reference'))],
        'info':        {**{name: value for name, value in about.items() if value}, 'imported-from': 'nuclei'},
    }


def convert(text: str) -> Converted:
    """
    Write a Nuclei template as a Phantom signature.

    Raises:
        Refused: It is no HTTP template, or asks for something Phantom
            does not do.
    """

    try:
        data = SignatureParser.load(text)

    except ValueError as error:
        raise Refused('Not a readable YAML template', str(error)[:200]) from error

    if not isinstance(data.get('info'), dict) or not data.get('id'):
        raise Refused('Not a Nuclei template')

    protocol = next((name for name in OTHER_PROTOCOLS if name in data), None)

    if protocol:
        raise Refused('Not an HTTP template', protocol)

    if 'flow' in data:
        raise Refused('Decides its next request in code', 'flow')

    extra = [str(key) for key in data if key not in TEMPLATE_KEYS and data[key] not in (None, False)]

    if extra:
        raise Refused('Uses a setting Phantom does not have', ', '.join(extra))

    identifier = str(data['id'])

    try:
        values = read_values(data)
        blocks = [convert_block(block, values) for block in data.get('http') or data.get('requests') or []]

    except (AttributeError, KeyError, TypeError, IndexError, ExpressionError) as error:
        raise Refused('Not written as Nuclei templates are', str(error)[:200]) from error

    if values.asked and (len(blocks) > 1 or 'payloads' in blocks[0][0] or values.asked != blocks[0][1] or values.asked > MAX_EARLIER):
        raise Refused('Compares answers in a way Phantom does not have')

    if not any('matchers' in block for block, _count in blocks):
        raise Refused('Only reads values and has nothing to match')

    about = details(data['info'])
    signature = {
        'id': identifier,
        **{name: value for name, value in about.items() if value},
        **({'variables': values.constants} if values.constants else {}),
        **({'stop-at-first-match': True} if data.get('stop-at-first-match') else {}),
        'requests': [block for block, _count in blocks],
    }

    template = yaml.dump(signature, Dumper=DUMPER, sort_keys=False, allow_unicode=True, width=1_000)
    compiled = compile_signature(template)

    if len(identifier) > 100 or not compiled.is_valid or compiled.definition is None:
        raise Refused('Not a valid signature after reading it', '; '.join(compiled.errors[:3]) or 'its id is too long')

    count = sum(number for _block, number in blocks)

    return Converted(identifier, template, compiled.definition, count, bool(DISTURBING & set(about['tags'])) or count > MANY_REQUESTS)
