"""
Jaeles signatures as Phantom signatures.

A Jaeles detection is a line of script (`StatusCode() == 200 &&
StringSearch("body", "x")`); it is read by Phantom's own expression
parser and written with Phantom's names. `variables` become payload
lists, `origin` an earlier request that conditions ask about by number,
and a `fuzz` signature a list of payloads for the parameters the crawler
finds.
"""

import base64
import itertools
import random
import re
import string

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from app.core.signatures.expressions import ExpressionError, parse, portable_regex
from app.core.signatures.nuclei import Converted, Refused, listed, quoted
from app.core.signatures.parser import SignatureParser
from scripts.convertlib.common import finish, flattened, joined, noted, strings


PLACE = re.compile(r'\{\{\s*\.(\w+)\s*(\|\s*b64dec\s*)?\}\}|\[\[\s*\.(\w+)\s*\]\]')

LITERAL = re.compile(r'\{\{\s*"([^"]*)"\s*\}\}')

TARGET = {
    'BaseURL': '{{BaseURL}}',
    'URL':     '{{BaseURL}}',
    'Raw':     '{{BaseURL}}',
    'Domain':  '{{Hostname}}',
    'Host':    '{{Host}}',
    'Port':    '{{Port}}',
    'Scheme':  '{{Scheme}}',
    'Path':    '{{Path}}',
    'Version': 'phantom',
    'root':    '{{BaseURL}}',
}

OWN_NAMES = ('BaseURL', 'RootURL', 'Hostname', 'Host', 'Port', 'Scheme', 'Path', 'File')

LISTENER = re.compile(r'(?:[\w-]+\.)*(?:burpcollaborator\.net|ngrok\.io)')
"""
Hosts that listened for the authors of the signatures. Nothing is ever
sent to them: Phantom's own callback address takes their place.
"""

LOOKED_UP = re.compile(r'(nslookup(?:\s|%20|\+)+)' + LISTENER.pattern)
"""
A name lookup instead of a request; Phantom's callbacks are HTTP.
"""

CALLBACK = '{{interactsh-url}}'

CALLED = 'contains(interactsh_protocol, "http")'

REDIRECT_HOST = 'phantom-check.example.com'

GUESSES = ('id', 'q', 'url', 'page', 'file', 'path', 'search', 'redirect', 'next', 'lang')

SEVERITY = {'info': 'info', 'potential': 'info', 'low': 'low', 'medium': 'medium', 'high': 'high', 'critical': 'critical'}

TOPICS = ('xss', 'sqli', 'ssrf', 'ssti', 'lfi', 'rce', 'xxe', 'crlf', 'cors', 'redirect', 'takeover', 'wordpress', 'traversal')

REQUEST_KEYS = {'method', 'url', 'headers', 'body', 'data', 'redirect', 'detections', 'generators', 'timeout', 'encoding'}

BODY = {'body': 'body', 'resbody': 'body', 'obody': 'body_1', 'oresbody': 'body_1'}

HEADER = {'resheaders': 'header', 'resheader': 'header', 'headers': 'header', 'header': 'header', 'oheaders': 'header_1', 'oresheaders': 'header_1'}

WHOLE = {'response': ('header', 'body'), 'oresponse': ('header_1', 'body_1')}

MAX_VARIANTS = 200

OWN_ADDRESS = re.compile(r'\s*&&\s*!StringSearch\("resHeaders", "Location: https://\{\{\.Host\}\}"\)')
"""
An exception for redirects to the target itself, next to a check that
the redirect starts with another host: it never decides anything.
"""

NEVER = re.compile(r'StatusCode\(\)\s*<\s*(\d+)\s*&&\s*StatusCode\(\)\s*>=\s*(\d+)')


def places(component: Tuple) -> Tuple[str, ...]:
    """
    Where a detection looks, in Phantom's names.
    """

    name = str(component[1]).lower() if component[0] == 'value' else ''

    if name in WHOLE:
        return WHOLE[name]

    if name not in BODY and name not in HEADER:
        raise Refused('Looks at a part of the answer Phantom does not have', name)

    return (BODY.get(name) or HEADER[name],)


def text_of(node: Tuple) -> str:
    """
    A text argument, joined where it is written as `"a" + "b"`.
    """

    if node[0] == 'binary' and node[1] == '+':
        return text_of(node[2]) + text_of(node[3])

    if node[0] != 'value':
        raise ExpressionError('a text is expected')

    return str(node[1])


def pattern_of(node: Tuple) -> str:
    pattern = text_of(node).replace('[:alnum:]', 'a-zA-Z0-9')
    portable_regex(pattern)

    return pattern


def word_of(node: Tuple) -> str:
    return re.sub(r'\\([^\w\\])', r'\1', text_of(node))


def write(node: Tuple) -> str:
    """
    A detection as a condition of Phantom.

    Raises:
        Refused: It uses a function Phantom has nothing for.
    """

    kind = node[0]

    if kind == 'value':
        return quoted(node[1]) if isinstance(node[1], str) else str(node[1]).lower()

    if kind == 'not':
        return f'!({write(node[1])})'

    if kind == 'binary':
        return write_binary(node)

    if kind != 'call':
        raise ExpressionError(f'{node[1]!r} is not known')

    name, arguments = node[1], node[2]

    if name == 'StringSearch' and len(arguments) == 2:
        return joined('||', [f'contains({place}, {quoted(word_of(arguments[1]))})' for place in places(arguments[0])])

    if name == 'RegexSearch' and len(arguments) == 2:
        return joined('||', [f'regex({quoted(pattern_of(arguments[1]))}, {place})' for place in places(arguments[0])])

    if name == 'Diff':
        return '!(body == body_1)'

    simple = {
        'StatusCode': 'status_code', 'ContentLength': 'content_length', 'ResponseTime': 'duration',
        'OriginStatusCode': 'status_code_1', 'OriginContentLength': 'content_length_1', 'OriginResponseTime': 'duration_1',
    }.get(name)

    if simple is None:
        raise Refused('Needs a browser' if name == 'HasPopUp' else 'Uses a function Phantom does not have', f'{name}()')

    return simple


def write_binary(node: Tuple) -> str:
    operator, left, right = node[1:]

    if operator in ('&&', '||'):
        return joined(operator, [write(part) for part in flattened(node, operator)])

    if (left[0], left[1]) == ('call', 'abs') and operator in ('>', '>=') and len(left[2]) == 1 and left[2][0][:2] == ('binary', '-'):
        first, second, limit = write(left[2][0][2]), write(left[2][0][3]), write(right)

        return f'({first} - {second} {operator} {limit} || {second} - {first} {operator} {limit})'

    counts = [side for side in (left, right) if (side[0], side[1]) == ('call', 'StringCount')]

    if counts:
        if len(counts) != 2 or text_of(left[2][1]) != text_of(right[2][1]):
            raise Refused('Uses a function Phantom does not have', 'StringCount()')

        needle = quoted(word_of(left[2][1]))
        sides = [' + '.join(f'(len({place}) - len(replace({place}, {needle}, "")))' for place in places(side[2][0])) for side in (left, right)]

        return f'({sides[0]} {operator} {sides[1]})'

    if operator == '!=':
        return f'!({write(left)} == {write(right)})'

    return f'({write(left)} {operator} {write(right)})'


def read_detection(text: str) -> Tuple:
    text = ' '.join(text.split('\n')).strip().rstrip(';')
    never = NEVER.search(text)

    if (never and int(never.group(1)) <= int(never.group(2))) or 'StatusCode() == 999' in text:
        raise Refused('Its condition can never hold', text[:120])

    parts = re.split(r"""("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", text)
    parts[::2] = [re.sub(r'&&\s*&&', '&&', part.replace('Math.abs', 'abs').replace('!==', '!=').replace('===', '==')) for part in parts[::2]]

    try:
        return parse(''.join(parts))

    except ExpressionError as error:
        raise Refused('Uses a condition Phantom cannot evaluate', f'{text[:120]}: {error}') from error


def native(node: Tuple) -> Optional[List[Dict[str, Any]]]:
    """
    `StatusCode() == 200 && StringSearch(...)` as status, word and regex
    matchers, whose findings quote what they recognised; None when the
    detection is more than that.
    """

    made: List[Dict[str, Any]] = []

    for part in flattened(node, '&&'):
        if part[0] == 'binary' and part[1] == '==' and part[2] == ('call', 'StatusCode', []) and part[3][0] == 'value':
            made.append({'type': 'status', 'status': [int(part[3][1])]})
            continue

        if part[0] != 'call' or part[1] not in ('StringSearch', 'RegexSearch') or len(part[2]) != 2:
            return None

        found = places(part[2][0])

        if found not in (('body',), ('header',)):
            made.append({'type': 'dsl', 'dsl': [write(part)]})
            continue

        in_header = found == ('header',)

        if part[1] == 'StringSearch':
            made.append({'type': 'word', **({'part': 'header'} if in_header else {}), 'words': [word_of(part[2][1])], **({'case-insensitive': True} if in_header else {})})
        else:
            made.append({'type': 'regex', **({'part': 'header'} if in_header else {}), 'regex': [portable_regex(pattern_of(part[2][1]), ignore_case=in_header)]})

    return made


def matchers_of(detections: List[str]) -> Dict[str, Any]:
    """
    The matchers of a request: one detection holding is enough.
    """

    if not detections:
        return {}

    try:
        trees = [read_detection(text) for text in detections]
        every = [native(tree) for tree in trees]

        if len(trees) == 1 and every[0]:
            return {'matchers-condition': 'and', 'matchers': every[0]}

        return {'matchers-condition': 'or', 'matchers': [matcher for tree, made in zip(trees, every) for matcher in (made if made and len(made) == 1 else [{'type': 'dsl', 'dsl': [write(tree)]}])]}

    except ExpressionError as error:
        raise Refused('Uses a condition Phantom cannot evaluate', str(error)[:200]) from error


class Names:
    """
    What the placeholders of one signature stand for.

    Attributes:
        single: Names with one value.
        many: Names with a list of values.
        calls_back: Whether a callback address was put in.
    """

    def __init__(self, data: Dict[str, Any], detections: List[str]):
        self.single: Dict[str, str] = {}
        self.many: Dict[str, List[str]] = {}
        self.source = random.Random(str(data.get('id')))
        self.calls_back = False
        self.watched = ' '.join(detections)

        for item in [*listed(data.get('params')), *listed(data.get('variables'))]:
            for name, value in (item or {}).items():
                self.add(str(name).strip(), value)

    def add(self, name: str, value: Any) -> None:
        text = '' if value is None else str(value)
        generated = re.fullmatch(r'\s*RandomString\((\d+)\)\s*', text)

        if generated:
            text = ''.join(self.source.choices(string.ascii_lowercase, k=int(generated.group(1))))

        if re.match(r'\s*[A-Z]\w+\(', text):
            raise Refused('Reads payloads from a file that is not part of the template', text.strip()[:80])

        lines = [line.strip() for line in text.split('\n') if line.strip()] or ['']
        looked_for = re.search(r'\{\{\s*\.' + re.escape(name) + r'\s*\}\}', self.watched) is not None

        if looked_for:
            lines = [REDIRECT_HOST if line == '{{.oob}}' or LISTENER.fullmatch(line) else line for line in lines]

        self.single.pop(name, None)
        self.many.pop(name, None)

        if len(lines) == 1:
            self.single[name] = lines[0]
        else:
            self.many[name] = lines

    def fill(self, text: Any, chosen: Optional[Dict[str, str]] = None, depth: int = 0) -> str:
        """
        The text with every placeholder in Phantom's terms; a name with
        many values stays as a payload placeholder.
        """

        if depth > 5:
            raise Refused('Its values refer to each other')

        def value(match: re.Match) -> str:
            name = match.group(1) or match.group(3)

            if chosen and name in chosen:
                found = chosen[name]
            elif name in self.single:
                found = self.fill(self.single[name], chosen, depth + 1)
            elif name in self.many or name == 'payload':
                return f'{{{{{self.placeholder(name)}}}}}'
            elif name == 'oob':
                self.calls_back = True

                return CALLBACK
            elif name in TARGET:
                return TARGET[name]
            else:
                raise Refused('Uses a function or value Phantom does not have', match.group(0))

            return base64.b64decode(found).decode('utf-8', 'replace') if match.group(2) else found

        filled = PLACE.sub(value, LITERAL.sub(lambda match: match.group(1), str(text)))

        filled = LOOKED_UP.sub(r'\1example.com', filled)

        if LISTENER.search(filled):
            self.calls_back = True
            filled = LISTENER.sub(CALLBACK, filled)

        return filled.replace(f'{{{{Hostname}}}}.{CALLBACK}', CALLBACK)

    @staticmethod
    def placeholder(name: str) -> str:
        return f'{name}_value' if name in OWN_NAMES else name


def path_of(url: str) -> str:
    """
    A request address as a path of the target.
    """

    url = url.strip()

    for start in ('{{BaseURL}}', '{{Scheme}}://{{Host}}'):
        if url.startswith(start):
            rest = url[len(start):] or '/'

            if rest[0] == ':':
                raise Refused('Sends requests to another port than the target', url[:120])

            rest = rest if rest[0] in '/{' else f'/{rest}'

            return rest if start == '{{BaseURL}}' else f'{{{{RootURL}}}}{rest}'

    raise Refused('Sends requests somewhere else than to the target', url[:120])


def headers_of(request: Dict[str, Any]) -> Dict[str, str]:
    return {str(name): str(value) for item in listed(request.get('headers')) if item for name, value in item.items()}


def prefixes_of(data: Dict[str, Any], notes: List[str]) -> List[str]:
    """
    The folders a signature also looks in. The ports it also looks at
    are other targets, so they are named in the notes.
    """

    replicate = data.get('replicate') or {}

    if replicate.get('ports'):
        notes.append(f'Jaeles also asks ports {replicate["ports"]}; scan those as targets of their own.')

    return ['', *(f'/{part.strip().strip("/")}' for part in str(replicate.get('prefixes') or '').split(',') if part.strip())]


def used_lists(names: Names, texts: List[str], payloads: List[str]) -> Dict[str, List[str]]:
    lists = {**names.many, **({'payload': payloads} if payloads else {})}

    return {names.placeholder(name): items for name, items in lists.items() if any(f'{{{{{names.placeholder(name)}}}}}' in text for text in texts)}


def block_of(names: Names, request: Dict[str, Any], paths: List[str], headers: Dict[str, str], payloads: List[str], chosen: Dict[str, str]) -> Tuple[Dict[str, Any], int]:
    """
    One request block, and how many requests it sends.
    """

    body = request.get('body') if request.get('body') is not None else request.get('data')
    made: Dict[str, Any] = {'method': str(request.get('method') or 'GET').strip().upper(), 'path': paths}
    before = names.calls_back
    names.calls_back = False

    if headers:
        made['headers'] = {names.fill(name, chosen): names.fill(value, chosen) for name, value in headers.items()}

    if body:
        made['body'] = names.fill(body, chosen).rstrip('\n')

    lists = used_lists(names, strings(made), payloads)

    if lists:
        made['attack'] = 'clusterbomb' if len(lists) > 1 else 'batteringram'
        made['payloads'] = {name: [names.fill(item, chosen) for item in items] for name, items in lists.items()}

    made['redirects'] = bool(request.get('redirect'))
    calls_back = CALLBACK in ' '.join(strings(made))
    names.calls_back = before or calls_back
    detections = [names.fill(OWN_ADDRESS.sub('', str(text)), chosen) for text in listed(request.get('detections'))]

    if calls_back:
        detections = [text for text in detections if CALLBACK not in text]

    if any(re.search(r'\{\{\w', text) for text in detections):
        raise Refused('Looks for the payload or the target in the answer', next(text for text in detections if '{{' in text)[:120])

    if calls_back and listed(request.get('detections')):
        kept = [text.replace('<html><body>[a-z0-9]+</body>|', '') for text in detections]
        kept = [text for text in kept if '<html><body>[a-z0-9]+' not in text]
        made.update(matchers_of(kept) or {'matchers': []})
        made['matchers'] = [*([{'type': 'dsl', 'dsl': [joined('&&' if made['matchers-condition'] == 'and' else '||', [condition_of(matcher) for matcher in made['matchers']])]}] if made['matchers'] else []), {'type': 'dsl', 'dsl': [CALLED]}]
        made['matchers-condition'] = 'or'
    else:
        made.update(matchers_of(detections))

    count = len(paths)

    for items in lists.values():
        count *= len(items)

    return made, count


def condition_of(matcher: Dict[str, Any]) -> str:
    part = matcher.get('part', 'body')

    if matcher['type'] == 'status':
        return f'(status_code == {matcher["status"][0]})'

    if matcher['type'] == 'word':
        return f'contains({part}, {quoted(matcher["words"][0])})'

    if matcher['type'] == 'regex':
        return f'regex({quoted(matcher["regex"][0])}, {part})'

    return matcher['dsl'][0]


def choices(names: Names, texts: List[str], payloads: List[str]) -> List[Dict[str, str]]:
    """
    The values to write out one by one: those of the names a detection
    looks for, and of names that hold a whole address.
    """

    asked = {match.group(1) or match.group(3) for text in texts for match in PLACE.finditer(text)}
    lists = {**names.many, **({'payload': payloads} if payloads else {})}
    spread = {name: items for name, items in lists.items() if name in asked or any('{{.' in item for item in items if name != 'payload')}
    made = [dict(zip(spread, values)) for values in itertools.islice(itertools.product(*spread.values()), MAX_VARIANTS + 1)]

    if len(made) > MAX_VARIANTS:
        raise Refused('Looks for the payload or the target in the answer', 'more than 200 combinations')

    return [{name: names.fill(value) for name, value in item.items()} for item in made]


def generated(names: Names, request: Dict[str, Any], notes: List[str]) -> List[Tuple[List[str], Dict[str, str]]]:
    """
    Where a `fuzz` request puts its payloads: the paths of one block,
    and a block for each header it changes.
    """

    paths: List[str] = []
    headers: List[Dict[str, str]] = []

    for written in listed(request.get('generators')):
        for name, inside in re.findall(r'(\w+)\s*\((.*?)\)\s*(?:;|$)', str(written).strip()):
            found = [first or second for first, second in re.findall(r'"([^"]*)"|\'([^\']*)\'', inside)]
            original = '{{.BaseURL}}' if name == 'Header' else ''
            value = re.sub(r'\[\[\s*\.(original|origin)\s*\]\]', original, found[0]) if found else ''

            if name == 'Query':
                asked = [found[1]] if len(found) > 1 and found[1] != '*' else GUESSES
                paths += [f'/?{parameter}={value}' for parameter in asked]
            elif name == 'Path':
                paths.append('/' + value.lstrip('/') if not value.startswith('{{') else '/' + value)
            elif name == 'Header' and len(found) > 1:
                headers.append({found[1]: value})
            elif name == 'Cookie':
                headers.append({'Cookie': f'session={value}'})
            elif name == 'Method':
                notes.append('Jaeles also changes the request method; this signature sends GET.')
            elif name == 'Body':
                notes.append('Jaeles also puts the payload in form bodies; Phantom does that for JSON bodies seen in traffic.')
            else:
                raise Refused('Puts its payload where Phantom does not', str(written)[:120])

    paths = list(dict.fromkeys(paths))

    return [*([(paths, {})] if paths else []), *((['/'], header) for header in headers)]


def whole_requests(requests: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    The requests, with one written as two list items (its generators,
    then its detections) put together again.
    """

    whole: List[Dict[str, Any]] = []

    for request in requests:
        if set(request) == {'detections'} and whole and 'generators' in whole[-1] and 'detections' not in whole[-1]:
            whole[-1] = {**whole[-1], **request}
        else:
            whole.append(request)

    return whole


def requests_of(data: Dict[str, Any], names: Names, notes: List[str]) -> Tuple[List[Dict[str, Any]], int]:
    """
    Every request block of a signature, the `origin` first.
    """

    made: List[Dict[str, Any]] = []
    total = 0
    payloads = [str(item) for item in listed(data.get('payloads'))]
    requests = [request for request in whole_requests(listed(data.get('requests'))) if request.get('detections') or request.get('url')]
    compares = re.search(r'Origin|Diff\(|["\']o(res|headers|body)', ' '.join(text for request in requests for text in strings(request.get('detections')))) is not None

    if compares:
        origin = data.get('origin') or {}
        path = path_of(names.fill(origin.get('url') or '{{.BaseURL}}'))
        first, _count = block_of(names, {**origin, 'detections': []}, [path], headers_of(origin), [], {})

        if 'payloads' in first:
            raise Refused('Compares answers in a way Phantom does not have', 'an origin with a list of values')

        made.append(first)
        total += 1

    prefixes = prefixes_of(data, notes)

    for request in requests:
        extra = [str(key) for key in request if key not in REQUEST_KEYS and request[key] not in (None, False)]

        if extra:
            raise Refused('Needs a browser' if 'engine' in extra else 'Uses a request setting Phantom does not have', ', '.join(extra))

        if request.get('encoding') not in (None, 'URL()'):
            raise Refused('Uses a request setting Phantom does not have', f'encoding: {request["encoding"]}')

        sends = [quote(names.fill(item), safe='') for item in payloads] if request.get('encoding') else payloads

        for chosen in choices(names, [str(text) for text in listed(request.get('detections'))], sends):
            if request.get('generators'):
                sent = [([names.fill(path, chosen) for path in paths], {**headers_of(request), **headers}) for paths, headers in generated(names, request, notes)]
            else:
                path = path_of(names.fill(request.get('url') or '', chosen))
                sent = [([path if not prefix or path.startswith('{{RootURL}}') else f'{prefix}{path}' for prefix in prefixes], headers_of(request))]

            for paths, headers in sent:
                block, count = keep_chosen(block_of(names, request, list(dict.fromkeys(paths)), headers, sends, chosen), chosen)
                made.append(block)
                total += count

    return made, total


def keep_chosen(made: Tuple[Dict[str, Any], int], chosen: Dict[str, str]) -> Tuple[Dict[str, Any], int]:
    """
    A block whose written-out payload is a list of one again, so the
    engine still points it at the parameters the crawler found.
    """

    block, count = made
    payload = chosen.get('payload')

    if payload and 'payloads' not in block:
        block['path'] = [path.replace(f'={payload}', '={{payload}}') for path in block['path']]

        if any('{{payload}}' in path for path in block['path']):
            block['payloads'] = {'payload': [payload]}
            block['attack'] = 'batteringram'

    return block, count


def about(data: Dict[str, Any], identifier: str, folder: str, notes: List[str], extra: Dict[str, Any]) -> Dict[str, Any]:
    info = data.get('info') or {}
    name = str(info.get('name') or data.get('name') or identifier)
    known = f'{identifier} {name}'.replace('–', '-').upper()
    cve = re.search(r'CVE-\d{4}-\d{4,}', known)
    references = [text for text in strings(data.get('references') or data.get('reference')) if text.startswith('http')]
    author = info.get('author') or info.get('Author')
    more = {'imported-from': 'jaeles'}

    if cve:
        more['cve-id'] = cve.group(0)

    if info.get('confidence'):
        more['confidence'] = str(info['confidence']).lower()

    values = {
        'id':         identifier,
        'name':       name[:255],
        'author':     str(author)[:100] if author else None,
        'severity':   SEVERITY.get(str(info.get('risk') or data.get('risk') or 'info').lower(), 'info'),
        'tags':       list(dict.fromkeys([folder, *(['cve'] if cve else []), *(topic for topic in TOPICS if topic.upper() in known), 'jaeles'])),
        'references': references,
        'info':       noted(more, notes),
        **extra,
    }

    return {key: value for key, value in values.items() if value}


def slug(text: str) -> str:
    return re.sub(r'[^a-z0-9.]+', '-', text.lower()).strip('-')[:92]


def convert_rules(data: Dict[str, Any], source: Path) -> List[Converted]:
    """
    The rules of a passive signature, each a signature of its own that
    looks at the page the scan starts from.
    """

    found: List[Converted] = []
    failed: Optional[Refused] = None

    for rule in data['rules']:
        try:
            matchers = matchers_of([str(text) for text in listed(rule.get('detections'))])
            named = {'name': f'{rule.get("reason") or rule.get("id")}', 'risk': data.get('risk')}
            notes = ['Jaeles reads every answer with this rule; this signature reads the page the scan starts from.']
            extra = {'requests': [{'method': 'GET', 'path': ['/'], 'redirects': True, **matchers}]}
            found.append(finish(about(named, f'jaeles-{source.stem}-{slug(str(rule.get("id")))}'[:100], 'passive', notes, extra), 1, quiet=True))

        except Refused as refusal:
            failed = refusal

    if not found and failed:
        raise failed

    return found


def is_jaeles(data: Dict[str, Any]) -> bool:
    if isinstance(data.get('rules'), list) or 'routines' in data:
        return True

    return any(isinstance(request, dict) and ('detections' in request or 'conclusions' in request or 'generators' in request) for key in ('requests', 'dns') for request in listed(data.get(key)))


def convert_jaeles(text: str, source: Path) -> List[Converted]:
    """
    Convert one Jaeles file.

    Raises:
        Refused: Phantom cannot run it as written.
    """

    data = SignatureParser.load(text)

    if isinstance(data.get('rules'), list):
        return convert_rules(data, source)

    if 'routines' in data:
        raise Refused('Only starts other signatures')

    if 'dns' in data:
        raise Refused('Not an HTTP template', 'dns')

    notes: List[str] = []
    detections = [text for request in listed(data.get('requests')) for text in strings(request.get('detections'))]

    try:
        names = Names(data, detections)
        requests, count = requests_of(data, names, notes)

    except (AttributeError, KeyError, TypeError, IndexError, ValueError) as error:
        if isinstance(error, Refused):
            raise

        raise Refused('Not written as Jaeles signatures are', str(error)[:200]) from error

    if not any(block.get('matchers') for block in requests):
        raise Refused('Only reads values and has nothing to match')

    writes = any(block['method'] not in ('GET', 'HEAD', 'OPTIONS') and block['method'] != 'POST' for block in requests)
    quiet = writes or data.get('type') == 'fuzz' or 'dos' in slug(str(data.get('id'))).split('-')
    identifier = f'jaeles-{slug(str(data.get("id") or source.stem))}'

    return [finish(about(data, identifier, source.parent.name, notes, {'requests': requests}), count, quiet)]
