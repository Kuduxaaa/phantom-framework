"""
Nuclei templates, through Phantom's own importer
(`app/core/signatures/nuclei.py`) with what it leaves out and a script
can still say: payloads in files next to the templates, `flow` that only
chains HTTP steps, and matchers on numbered answers (`body_2`).
"""

import re

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from app.core.signatures.dsl import MAX_EARLIER
from app.core.signatures.expressions import ExpressionError, parse
from app.core.signatures.nuclei import (
    DUMPER,
    EARLIER_NAMES,
    OTHER_PROTOCOLS,
    TEMPLATE_KEYS,
    Converted,
    Refused,
    convert,
    convert_block,
    details,
    listed,
    numbered,
    quoted,
    read_values,
)
from app.core.signatures.parser import SignatureParser
from scripts.convertlib.common import finish, flattened, joined, noted, render


MAX_LINES = 5_000

NESTED = re.compile(r"""(\{\{[\w]+\([^{}]*?)(['"]?)\{\{(\w+)\}\}\2([^{}]*\)\}\})""")

NOT_AN_ADDRESS = re.compile(r'^\s*Host\s*!=\s*ip\s*$')

READS = ('GET', 'HEAD', 'OPTIONS')


def blocks_of(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [block for block in data.get('http') or data.get('requests') or [] if isinstance(block, dict)]


def read_list(name: str, source: Path) -> List[str]:
    """
    The lines of a payload file, looked up from the template's folder
    upwards and never outside the folder it was found from.
    """

    for folder in source.resolve().parents:
        path = (folder / name).resolve()

        if path.is_file() and path.is_relative_to(folder):
            lines = [line for line in path.read_text('utf-8', 'replace').splitlines() if line.strip()]

            if not lines or len(lines) > MAX_LINES:
                raise Refused('Its payload file is empty or too long', f'{name}: {len(lines)} lines')

            return lines

    raise Refused('Its payload file is not there', name)


def drop_version_check(block: Dict[str, Any], notes: List[str]) -> None:
    """
    A plugin template compares the version it read with a list of newest
    versions, only to name the match; it matches without that too.
    """

    kept = [matcher for matcher in block.get('matchers') or [] if 'compare_versions(' not in str(matcher.get('dsl'))]

    if 'last_version' not in (block.get('payloads') or {}) or not kept or str(block.get('matchers-condition') or 'or') != 'or':
        return

    block['matchers'] = kept
    block['payloads'] = {name: value for name, value in block['payloads'].items() if name != 'last_version'}
    block['extractors'] = [item for item in block.get('extractors') or [] if not (item.get('internal') and 'version' in str(item.get('name')))]
    notes.append('It reports the installed version and does not compare it with the newest one.')


def join_slash(block: Dict[str, Any]) -> None:
    """
    `{{BaseURL}}{{path}}` with payloads that all start with a slash, as
    `{{BaseURL}}/{{path}}` with payloads that do not.
    """

    for name, items in (block.get('payloads') or {}).items():
        holder = f'{{{{{name}}}}}'
        texts = [*listed(block.get('path')), *listed(block.get('raw'))]
        glued = [re.compile(r'(^\{\{(?:BaseURL|RootURL)\}\})' + re.escape(holder)), re.compile(r'(^\s*[A-Z]+ )' + re.escape(holder))]
        used = sum(str(text).count(holder) for text in [*texts, block.get('body'), block.get('headers'), block.get('matchers')])
        found = sum(len(pattern.findall(str(text))) for text in texts for pattern in glued)

        if not isinstance(items, list) or not found or used != found or not all(str(item).startswith('/') for item in items):
            continue

        def changed(text: Any) -> str:
            for pattern in glued:
                text = pattern.sub(lambda match: f'{match.group(1)}/{holder}', str(text))

            return text

        block['payloads'][name] = [str(item)[1:] for item in items]

        for key in ('path', 'raw'):
            if block.get(key):
                block[key] = [changed(text) for text in listed(block[key])]


def number_parts(matcher: Dict[str, Any]) -> Dict[str, Any]:
    """
    A word or regex matcher on `body_2` as a condition.
    """

    part = str(matcher.get('part') or '')
    kind = matcher.get('type', 'word')

    if not numbered(part)[1] or kind not in ('word', 'regex') or matcher.get('encoding'):
        return matcher

    if kind == 'regex':
        checks = [f'regex({quoted(str(text))}, {part})' for text in listed(matcher.get('regex'))]
    elif matcher.get('case-insensitive'):
        checks = [f'contains(to_lower({part}), {quoted(str(word).lower())})' for word in listed(matcher.get('words'))]
    else:
        checks = [f'contains({part}, {quoted(str(word))})' for word in listed(matcher.get('words'))]

    return {**{key: value for key, value in matcher.items() if key in ('name', 'negative', 'condition', 'internal')}, 'type': 'dsl', 'dsl': checks}


def drop_address_check(block: Dict[str, Any], notes: List[str]) -> None:
    """
    Take out `Host != ip`, which only skips targets given as an address.
    """

    matchers = block.get('matchers') or []
    kept = []

    for matcher in matchers:
        checks = listed(matcher.get('dsl'))
        left = [text for text in checks if not NOT_AN_ADDRESS.match(str(text))]
        every = len(checks) == 1 or matcher.get('condition') == 'and'

        if len(left) == len(checks) or matcher.get('negative') or not every or (len(matchers) > 1 and block.get('matchers-condition') != 'and'):
            kept.append(matcher)
            continue

        notes.append('Nuclei skips this check when the target is an IP address; Phantom does not, so ignore a match there.')

        if left:
            kept.append({**matcher, 'dsl': left})

    block['matchers'] = kept


def flat(text: str) -> Tuple[str, bool]:
    """
    `{{md5({{num}})}}` as `{{md5(num)}}`, and whether that asks for a
    random value by name.
    """

    asked: Set[str] = set()

    def inner(match: re.Match) -> str:
        asked.add(match.group(3))

        return match.group(1) + match.group(3) + match.group(4)

    while (changed := NESTED.sub(inner, text)) != text:
        text = changed

    return text, 'randstr' in asked


def steps(data: Dict[str, Any], count: int) -> List[Tuple[List[List[int]], int]]:
    """
    What a `flow` asks for: for every step that reports, the groups of
    earlier steps of which one must have matched.

    Raises:
        Refused: The flow does more than chain HTTP steps.
    """

    refusal = Refused('Decides its next request in code', str(data['flow']).strip()[:120])

    try:
        tree = parse(re.sub(r'http \(', 'http(', str(data['flow']).strip().rstrip(';')))

    except ExpressionError as error:
        raise refusal from error

    names = {str(block.get('id')): number for number, block in enumerate(blocks_of(data)) if block.get('id')}

    def step(node: Tuple) -> int:
        if node[0] != 'call' or node[1] != 'http' or len(node[2]) != 1 or node[2][0][0] != 'value':
            raise refusal

        asked = node[2][0][1]
        number = names.get(asked, -1) if isinstance(asked, str) else asked - 1

        if not 0 <= number < count:
            raise refusal

        return number

    found = []

    for way in flattened(tree, '||'):
        groups = [[step(node) for node in flattened(part, '||')] for part in flattened(way, '&&')]
        found += [(groups[:-1], last) for last in groups[-1]]

    before = {number for groups, _last in found for group in groups for number in group}
    last = [number for _groups, number in found]

    if len(set(last)) != len(last) or before & set(last) or len(before | set(last)) != count:
        raise refusal

    if any(number > step for groups, step in found for group in groups for number in group):
        raise refusal

    return found


def asks(matcher: Dict[str, Any], number: int, offset: int) -> str:
    """
    A converted matcher as a condition on answer `number` of the whole
    signature, or on the one being matched when it is 0.
    """

    kind = matcher['type']
    part = matcher.get('part', 'body')
    operator = '&&' if matcher.get('condition') == 'and' else '||'

    def name(text: str) -> str:
        base, own = numbered(text)

        if own:
            return f'{base}_{own + offset}'

        if text in ('all', 'raw', 'response') and number:
            return f'concat(header_{number}, "\\n\\n", body_{number})'

        if text.startswith('interactsh') and number:
            raise Refused('Waits for a callback before its next request')

        return f'{text}_{number}' if number and text in EARLIER_NAMES else text

    def anywhere(check: str) -> str:
        places = ('header', 'body') if part == 'all' else (part,)

        return joined('||', [check.replace('\0', name(place)) for place in places])

    if kind == 'dsl':
        checks = [render(parse(text), name) for text in matcher['dsl']]
    elif kind == 'status':
        checks = [f'({name("status_code")} == {code})' for code in matcher['status']]
    elif kind == 'size' and part == 'body':
        checks = [f'({name("content_length")} == {size})' for size in matcher['size']]
    elif kind == 'regex':
        checks = [anywhere(f'regex({quoted(text)}, \0)') for text in matcher['regex']]
    elif kind == 'word' and matcher.get('case-insensitive') and part != 'header':
        checks = [anywhere(f'contains(to_lower(\0), {quoted(word.lower())})') for word in matcher['words']]
    elif kind == 'word':
        checks = [anywhere(f'contains(\0, {quoted(word)})') for word in matcher['words']]
    else:
        raise Refused('Decides its next request by a matcher Phantom cannot ask later', kind)

    if not checks:
        raise Refused('Not written as Nuclei templates are', 'an empty matcher')

    whole = joined(operator, checks)

    return f'!({whole})' if matcher.get('negative') else whole


def block_asks(block: Dict[str, Any], numbers: List[int], offset: int, compares: bool) -> Optional[str]:
    """
    Whether a step matched, as a condition on its answers. A step that
    compares its answers is asked about once, after the last of them.
    """

    if not block.get('matchers'):
        return None

    operator = '&&' if block.get('matchers-condition') == 'and' else '||'

    return joined('||', [joined(operator, [asks(matcher, number, offset) for matcher in block['matchers']]) for number in (numbers[-1:] if compares else numbers)])


def convert_flow(data: Dict[str, Any], notes: List[str]) -> Converted:
    """
    A template whose `flow` chains HTTP steps. Phantom sends every step
    and asks about the earlier answers in the one that reports, so it
    matches only when the whole chain did.
    """

    extra = [str(key) for key in data if key not in TEMPLATE_KEYS | {'flow'} and data[key] not in (None, False)]

    if extra:
        raise Refused('Uses a setting Phantom does not have', ', '.join(extra))

    raw = blocks_of(data)
    plan = steps(data, len(raw))
    values = read_values(data)
    made: List[Dict[str, Any]] = []
    numbers: List[List[int]] = []
    compares: List[bool] = []
    sent = total = 0

    for block in raw:
        values.asked = 0
        written = {**block, 'matchers': [{key: value for key, value in matcher.items() if key != 'internal'} for matcher in block.get('matchers') or []]}
        one, count = convert_block(written, values)

        if values.asked and ('payloads' in one or values.asked > count):
            raise Refused('Compares answers in a way Phantom does not have')

        own = 0 if 'payloads' in one else count
        made.append(one)
        numbers.append(list(range(sent + 1, sent + own + 1)))
        compares.append(bool(values.asked))
        sent += own
        total += count

    for groups, last in plan:
        needed = []

        for group in groups:
            asked = []

            for number in group:
                if 'payloads' in made[number] or numbers[number][-1] > MAX_EARLIER:
                    raise Refused('Compares answers in a way Phantom does not have', 'a chained step with payloads or many requests')

                condition = block_asks(made[number], numbers[number], numbers[number][0] - 1, compares[number])
                asked += [condition] if condition else []

            needed += [joined('||', asked)] if len(asked) == len(group) else []

        block = made[last]

        if not block.get('matchers'):
            raise Refused('Only reads values and has nothing to match')

        offset = numbers[last][0] - 1 if numbers[last] else 0

        if compares[last] and numbers[last][-1] > MAX_EARLIER:
            raise Refused('Compares answers in a way Phantom does not have')

        if compares[last] or (needed and len(block['matchers']) > 1 and block.get('matchers-condition') != 'and'):
            operator = '&&' if block.get('matchers-condition') == 'and' else '||'
            block['matchers'] = [{'type': 'dsl', 'dsl': [joined(operator, [asks(matcher, 0, offset) for matcher in block['matchers']])]}]

        if needed:
            block['matchers-condition'] = 'and'
            block['matchers'] = [*block['matchers'], {'type': 'dsl', 'condition': 'and', 'dsl': needed}]

    reporting = {last for _groups, last in plan}

    for number, block in enumerate(made):
        if number not in reporting:
            for key in ('matchers', 'matchers-condition', 'extractors', 'stop-at-first-match'):
                block.pop(key, None)

    for block in made:
        for matcher in block.get('matchers') or []:
            for condition in matcher.get('dsl') or []:
                parse(condition)

    changes = any(method_of(text) not in READS for block in made[1:] for text in block.get('raw') or [f'{block["method"]} '])

    if any(groups for groups, _last in plan):
        notes.append('Every step is sent even when an earlier one did not match; it is reported only when all of them did.')

    about = details(data['info'])
    about['info'] = noted(about['info'], notes)

    return finish({
        'id': str(data['id']),
        **{name: value for name, value in about.items() if value},
        **({'variables': values.constants} if values.constants else {}),
        **({'stop-at-first-match': True} if data.get('stop-at-first-match') or len(plan) > 1 else {}),
        'requests': made,
    }, total, quiet=changes)


def method_of(raw: str) -> str:
    return raw.split(' ', 1)[0].upper()


def convert_nuclei(text: str, source: Path) -> List[Converted]:
    """
    Convert one Nuclei template.

    Args:
        text: The template.
        source: Its file, for the payload lists it names.

    Raises:
        Refused: Phantom cannot run it as written.
    """

    text, random_name = flat(text)

    try:
        data = SignatureParser.load(text)

    except ValueError as error:
        raise Refused('Not a readable YAML template', str(error)[:200]) from error

    if not isinstance(data.get('info'), dict) or not data.get('id'):
        raise Refused('Not a template')

    protocol = next((name for name in OTHER_PROTOCOLS if name in data), None)

    if protocol:
        raise Refused('Not an HTTP template', protocol)

    notes: List[str] = []

    if random_name:
        data['variables'] = {'randstr': '{{rand_base(16)}}', **(data.get('variables') or {})}

    try:
        for block in blocks_of(data):
            drop_version_check(block, notes)

            if isinstance(block.get('payloads'), dict):
                block['payloads'] = {name: read_list(value.strip(), source) if isinstance(value, str) and '\n' not in value.strip() else value for name, value in block['payloads'].items()}
                join_slash(block)

            if block.get('matchers'):
                block['matchers'] = [number_parts(matcher) for matcher in block['matchers']]
                drop_address_check(block, notes)

        if 'flow' in data:
            return [convert_flow(data, notes)]

    except ExpressionError as error:
        raise Refused('Uses a condition Phantom cannot evaluate', str(error)[:200]) from error

    except (AttributeError, KeyError, TypeError, IndexError) as error:
        raise Refused('Not written as Nuclei templates are', str(error)[:200]) from error

    converted = convert(yaml.dump(data, Dumper=DUMPER, sort_keys=False, allow_unicode=True, width=1_000))

    if notes:
        signature = SignatureParser.load(converted.template)
        signature['info'] = noted(signature.get('info') or {}, notes)
        converted = finish(signature, converted.requests, converted.quiet)

    return [converted]
