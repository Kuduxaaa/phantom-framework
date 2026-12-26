"""
What both template formats need: writing conditions back as text and
finishing a signature.
"""

from itertools import chain
from typing import Any, Callable, Dict, List, Tuple

import yaml

from app.core.signatures.compiler import compile_signature
from app.core.signatures.nuclei import DISTURBING, DUMPER, MANY_REQUESTS, Converted, Refused, quoted


def joined(operator: str, parts: List[str]) -> str:
    return parts[0] if len(parts) == 1 else f'({f" {operator} ".join(parts)})'


def flattened(node: Tuple, operator: str) -> List[Tuple]:
    """
    The parts of `a && b && c`, however they were grouped.
    """

    if node[0] == 'binary' and node[1] == operator:
        return [*flattened(node[2], operator), *flattened(node[3], operator)]

    return [node]


def render(node: Tuple, name: Callable[[str], str] = str) -> str:
    """
    A parsed condition as text.

    `a != b` is written `!(a == b)`: the engine compares a condition it
    cannot evaluate as plain text, where a lone `!=` would hold.

    Args:
        node: What `expressions.parse` returned.
        name: Applied to every name.
    """

    kind = node[0]

    if kind == 'value':
        return quoted(node[1]) if isinstance(node[1], str) else str(node[1]).lower()

    if kind == 'name':
        return name(node[1])

    if kind == 'not':
        return f'!{render(node[1], name)}' if node[1][0] == 'call' else f'!({render(node[1], name)})'

    if kind == 'call':
        return f'{node[1]}({", ".join(render(item, name) for item in node[2])})'

    operator = node[1]

    if operator in ('&&', '||'):
        return joined(operator, [render(part, name) for part in flattened(node, operator)])

    left, right = render(node[2], name), render(node[3], name)

    if operator == '!=':
        return f'!({left} == {right})'

    if operator == 'contains':
        return f'contains({left}, {right})'

    if operator in ('=~', '!~'):
        return f'{"!" if operator == "!~" else ""}regex({right}, {left})'

    return f'({left} {operator} {right})'


def finish(signature: Dict[str, Any], requests: int, quiet: bool = False) -> Converted:
    """
    Write a signature as YAML, sure that Phantom reads it.

    Raises:
        Refused: Phantom's own compiler does not accept it.
    """

    template = yaml.dump(signature, Dumper=DUMPER, sort_keys=False, allow_unicode=True, width=1_000)
    compiled = compile_signature(template)
    identifier = str(signature['id'])

    if len(identifier) > 100 or not compiled.is_valid or compiled.definition is None:
        raise Refused('Not a valid signature after reading it', '; '.join(compiled.errors[:3]) or 'its id is too long')

    quiet = quiet or bool(DISTURBING & set(signature.get('tags') or [])) or requests > MANY_REQUESTS

    return Converted(identifier, template, compiled.definition, requests, quiet)


def noted(info: Dict[str, Any], notes: List[str]) -> Dict[str, Any]:
    """
    The signature's `info` with what differs from the original in
    `limitations`, which findings show.
    """

    return {**info, 'limitations': ' '.join(dict.fromkeys(notes))} if notes else info


def strings(value: Any) -> List[str]:
    """
    Every text inside lists and dictionaries.
    """

    if isinstance(value, dict):
        return list(chain.from_iterable(strings(item) for item in [*value.keys(), *value.values()]))

    if isinstance(value, list):
        return list(chain.from_iterable(strings(item) for item in value))

    return [] if value is None else [str(value)]
