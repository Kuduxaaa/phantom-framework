"""
Match and replace rules of the proxy.

A rule rewrites one part of every message passing through the proxy in
one direction: the first line, the headers or the body. Rules run in
order, each on the result of the one before; disabled rules are skipped.

Parts:

- `first_line` is `METHOD URL VERSION` for a request (the URL absolute,
  as the proxy sees it) and `VERSION STATUS REASON` for a response. A
  result that no longer has that shape is ignored for that message;
- `header` runs on each header line `Name: value` separately. A line
  replaced by nothing is removed. A rule whose match is empty adds its
  replacement as a new header line, so `match: ""` with
  `replace: "X-Debug: 1"` adds a header to every message;
- `body` runs on the body bytes as they travel (content codings kept, so
  a compressed body does not contain readable text) and only when the
  whole body was buffered; a body over the proxy body limit is passed on
  unchanged. Content-Length is set again by the relay.

Matching: a literal match replaces every occurrence, case-sensitively. A
regex match uses the `regex` package (Python `re` syntax); the
replacement may refer to groups (`\\1`, `\\g<name>`). Each regex
substitution stops after REWRITE_TIMEOUT; a rule that times out leaves
the message as it was and is logged once. Bodies are treated as Latin-1
text so every byte survives, and patterns and replacements are encoded
as UTF-8 first, so a UTF-8 body matches UTF-8 text.

`in_scope_only` limits a rule to hosts in the capture workspace's scope.

The module has no knowledge of storage, schemas or the API.
"""

import dataclasses
import logging

from typing import List, Literal, Optional, Tuple, Union

import regex

from app.core.proxy.capture import Headers
from app.core.proxy.intercept import Direction, RequestMessage, ResponseMessage
from app.core.proxy.intercept_rules import MAX_VALUE_LENGTH, RuleError


logger = logging.getLogger('ph-proxy.rewrite')


RewritePart = Literal['first_line', 'header', 'body']

PARTS = frozenset({'first_line', 'header', 'body'})
TARGETS = frozenset({'request', 'response'})

MAX_RULES = 100
REWRITE_TIMEOUT = 0.1

Message = Union[RequestMessage, ResponseMessage]


@dataclasses.dataclass(frozen=True)
class ReplaceRule:
    """
    One match and replace rule.

    Attributes:
        id: Stable identifier, unique within the list.
        target: 'request' or 'response'.
        part: 'first_line', 'header' or 'body'.
        match: Text or pattern to find; empty only for a header rule,
            which then adds `replace` as a header line.
        replace: Replacement; may be empty (removes what matched).
        regex: Treat `match` as a regular expression.
        enabled: Disabled rules are kept but skipped.
        in_scope_only: Apply only to hosts in the capture workspace's scope.
        comment: Free note shown with the rule.
    """

    id:            str
    target:        Direction
    part:          RewritePart
    match:         str
    replace:       str = ''
    regex:         bool = False
    enabled:       bool = True
    in_scope_only: bool = False
    comment:       str = ''

    def __post_init__(self) -> None:
        if self.target not in TARGETS:
            raise RuleError('target', 'must be "request" or "response"')

        if self.part not in PARTS:
            raise RuleError('part', 'must be "first_line", "header" or "body"')

        if len(self.match) > MAX_VALUE_LENGTH or len(self.replace) > MAX_VALUE_LENGTH:
            raise RuleError('match', f'match and replace are limited to {MAX_VALUE_LENGTH} characters')

        if not self.match and self.part != 'header':
            raise RuleError('match', 'only a header rule may have an empty match (it adds a header)')

        if not self.match and not _header_line(self.replace):
            raise RuleError('replace', 'a header to add must look like "Name: value"')

        if self.regex and self.match:
            try:
                object.__setattr__(self, '_compiled', regex.compile(self.match))
                object.__setattr__(self, '_compiled_bytes', regex.compile(_latin(self.match)))

            except regex.error as error:
                raise RuleError('match', f'not a valid regular expression: {error}') from error

    def substitute(self, text: str, body: bool = False) -> str:
        """
        Apply the rule to one piece of text.

        Args:
            text: Text to rewrite (Latin-1 text of the bytes for a body).
            body: Whether `text` is a body, whose pattern is UTF-8 encoded.

        Returns:
            The rewritten text; the input unchanged on a timeout.
        """

        if not self.regex:
            match, replace = (_latin(self.match), _latin(self.replace)) if body else (self.match, self.replace)

            return text.replace(match, replace)

        compiled = self.__dict__['_compiled_bytes'] if body else self.__dict__['_compiled']
        replace = _latin(self.replace) if body else self.replace

        try:
            return compiled.sub(replace, text, timeout=REWRITE_TIMEOUT)

        except TimeoutError:
            _warn_once(self.id)

            return text

        except (regex.error, IndexError) as error:
            logger.warning('Match and replace rule %s has an unusable replacement: %s', self.id, error)

            return text


def _latin(value: str) -> str:
    """
    UTF-8 text as the Latin-1 string of its bytes.
    """

    return value.encode('utf-8').decode('latin-1')


def _header_line(line: str) -> Optional[Tuple[str, str]]:
    """
    Split a `Name: value` line.

    Returns:
        Name and value, or None when the line is not a header.
    """

    name, colon, value = line.partition(':')
    name = name.strip()

    if not colon or not name or any(char in name for char in ' \t\r\n') or '\r' in value or '\n' in value:
        return None

    return name, value.strip()


_warned: set = set()


def _warn_once(rule_id: str) -> None:
    if rule_id not in _warned:
        _warned.add(rule_id)
        logger.warning('Match and replace rule %s timed out; the message was left as it was', rule_id)


@dataclasses.dataclass(frozen=True)
class RewriteSet:
    """
    An ordered list of match and replace rules.

    Attributes:
        rules: The rules, applied in order.
    """

    rules: Tuple[ReplaceRule, ...] = ()

    def __post_init__(self) -> None:
        if len(self.rules) > MAX_RULES:
            raise RuleError('rules', f'at most {MAX_RULES} rules')

        ids = [rule.id for rule in self.rules]

        if len(set(ids)) != len(ids):
            raise RuleError('id', 'rule ids must be unique')

    def touches(self, direction: Direction, in_scope: bool) -> bool:
        """
        Whether any rule would run on messages of one direction.

        Args:
            direction: 'request' or 'response'.
            in_scope: Whether the host is in the capture workspace's scope.

        Returns:
            True when the relay must buffer that side for rewriting.
        """

        return any(self._runs(rule, direction, in_scope) for rule in self.rules)

    @staticmethod
    def _runs(rule: ReplaceRule, direction: Direction, in_scope: bool) -> bool:
        return rule.enabled and rule.target == direction and (in_scope or not rule.in_scope_only)

    def apply(self, direction: Direction, message: Message, in_scope: bool) -> Optional[Message]:
        """
        Rewrite a message.

        Args:
            direction: Which message it is.
            message: The request or response.
            in_scope: Whether the host is in the capture workspace's scope.

        Returns:
            A rewritten copy, or None when no rule changed anything.
        """

        current = message

        for rule in self.rules:
            if self._runs(rule, direction, in_scope):
                current = _apply_rule(rule, current)

        return None if current == message else current


def _apply_rule(rule: ReplaceRule, message: Message) -> Message:
    """
    Apply one rule to a message.
    """

    if rule.part == 'header':
        return dataclasses.replace(message, headers=_rewrite_headers(rule, message.headers))

    if rule.part == 'body':
        if not message.body_complete:
            return message

        text = message.body.decode('latin-1')
        rewritten = rule.substitute(text, body=True)

        return message if rewritten == text else dataclasses.replace(message, body=rewritten.encode('latin-1'))

    return _rewrite_first_line(rule, message)


def _rewrite_headers(rule: ReplaceRule, headers: Headers) -> List[Tuple[str, str]]:
    """
    Apply a header rule line by line, or add a header for an empty match.
    """

    if not rule.match:
        added = _header_line(rule.replace)

        return [*headers, added] if added else list(headers)

    result: List[Tuple[str, str]] = []

    for name, value in headers:
        line = f'{name}: {value}'
        rewritten = rule.substitute(line)

        if rewritten == line:
            result.append((name, value))

            continue

        if not rewritten.strip():
            continue

        parsed = _header_line(rewritten)
        result.append(parsed if parsed else (name, value))

    return result


def _rewrite_first_line(rule: ReplaceRule, message: Message) -> Message:
    """
    Apply a first-line rule; a result without the line's shape is ignored.
    """

    version = message.http_version or 'HTTP/1.1'

    if isinstance(message, RequestMessage):
        line = f'{message.method} {message.url} {version}'
        parts = rule.substitute(line).split(' ')

        if len(parts) != 3 or not parts[0] or '://' not in parts[1] or not parts[2].startswith('HTTP/'):
            return message

        return dataclasses.replace(message, method=parts[0], url=parts[1], http_version=parts[2])

    line = f'{version} {message.status_code} {message.reason}'
    version_part, _, rest = rule.substitute(line).partition(' ')
    status, _, reason = rest.partition(' ')

    if not version_part.startswith('HTTP/') or not status.isdigit() or not 100 <= int(status) <= 599:
        return message

    return dataclasses.replace(message, http_version=version_part, status_code=int(status), reason=reason)

