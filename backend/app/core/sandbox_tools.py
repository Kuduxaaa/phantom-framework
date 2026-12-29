"""
The external tools the sandbox may run, and how their command lines are
built (`docs/guides/agent-sandbox.md`).

A command line is a list of arguments, never shell text. Each tool names
the options it accepts; anything else is refused, because many tools have
options that send traffic somewhere other than the target (a list of
targets, a proxy, followed redirects) or run code. The target is always
placed by Phantom, so an option cannot name a second one.
"""

import posixpath
import re
import shlex

from dataclasses import dataclass, field
from typing import Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple

from app.core.exceptions import InvalidValueError


WORKDIR = '/workspace'

WORDLIST = '/usr/share/dirb/wordlists/common.txt'

READABLE = (f'{WORKDIR}/', '/usr/share/')

NIKTO_COMMIT = '150cb9ef535eda24964253728374beddeed42607'

NIKTO_INSTALL = (
    'rm -rf /opt/nikto && git clone -q --depth 1 --branch 2.5.0 https://github.com/sullo/nikto /opt/nikto'
    f' && test "$(git -C /opt/nikto rev-parse HEAD)" = {NIKTO_COMMIT}'
)

SCRIPT = re.compile(r'(?:default|banner|(?:http|ssl|tls|ssh|ssh2|ftp|smtp|smb|smb2|mysql|rdp|imap|pop3|redis|mongodb|ms-sql|pgsql|vnc|snmp|ldap)-[a-z0-9-]+)')

ELSEWHERE = frozenset({
    'http-google-malware', 'http-xssed', 'http-virustotal', 'http-robtex-reverse-ip', 'http-robtex-shared-ns',
    'http-icloud-findmyiphone', 'http-icloud-sendmsg', 'http-cross-domain-policy', 'http-open-proxy', 'http-slowloris',
})
"""
Nmap scripts that ask third parties, use the target as a proxy or take it
down.
"""


def plain(value: str) -> str:
    """
    Any value.
    """

    return value


def readable(value: str) -> str:
    """
    A file in the workspace or installed with a tool, as a full path.
    """

    path = posixpath.normpath(posixpath.join(WORKDIR, value))

    if not path.startswith(READABLE):
        raise InvalidValueError(f'{value} is not in {WORKDIR} or /usr/share')

    return path


def scripts(value: str) -> str:
    """
    Nmap scripts that talk to the target alone.
    """

    for name in value.split(','):
        if not SCRIPT.fullmatch(name) or name in ELSEWHERE:
            raise InvalidValueError(f'The nmap script {name!r} is not available: name scripts one by one, such as http-title or ssl-cert')

    return value


def inline(value: str) -> str:
    """
    A value curl would otherwise read from a file.
    """

    if value.startswith('@'):
        raise InvalidValueError('Give the value itself instead of @file')

    return value


def number(value: str) -> str:
    """
    A whole number, such as a thread count.
    """

    if not value.isdigit():
        raise InvalidValueError(f'{value!r} is not a whole number')

    return value


Check = Callable[[str], str]


def accepts(check: "Check", value: str) -> bool:
    """
    Whether `check` takes `value` without refusing it.
    """

    try:
        check(value)

    except InvalidValueError:
        return False

    return True


@dataclass(frozen=True)
class SandboxTool:
    """
    One tool.

    Attributes:
        binary: What is run.
        packages: Debian packages that provide it.
        fixed: Arguments always given.
        flags: Options without a value.
        values: Options with a value, and how the value is checked.
        before_target: Arguments right before the target.
        setup: Shell command that finishes the installation.
        web: The target is a URL; otherwise a host.
        single: It sends one request, so path rules and a daily budget
            can be held.
        modes: Words the options may start with, the first one the default.
        wordlist: How a wordlist is given: an option, or '' for a word
            after the target.
    """

    binary:        str
    packages:      Tuple[str, ...]
    fixed:         Tuple[str, ...] = ()
    flags:         FrozenSet[str] = frozenset()
    values:        Mapping[str, Check] = field(default_factory=dict)
    before_target: Tuple[str, ...] = ()
    setup:         Optional[str] = None
    web:           bool = True
    single:        bool = False
    modes:         Tuple[str, ...] = ()
    wordlist:      Optional[str] = None


def options(names: str, **checked: Check) -> Dict[str, Check]:
    return {**{name: plain for name in names.split()}, **checked}


TOOLS: Dict[str, SandboxTool] = {
    'nmap': SandboxTool(
        binary='nmap', packages=('nmap',), web=False,
        flags=frozenset('-sV -sC -sT -sS -sU -Pn -n -F -O -A -v -vv -6 --open --reason --version-light --version-all --osscan-guess'.split()),
        values={**options('-p -T --top-ports --max-retries --host-timeout --max-rate --min-rate --scan-delay --version-intensity'), '--script': scripts},
    ),
    'dirb': SandboxTool(
        binary='dirb', packages=('dirb',), wordlist='',
        fixed=('-S',), flags=frozenset('-f -i -l -r -t -w -S'.split()), values=options('-a -c -H -N -X -z -u'),
    ),
    'gobuster': SandboxTool(
        binary='gobuster', packages=('gobuster', 'dirb'), modes=('dir', 'vhost'), wordlist='-w',
        fixed=('--no-progress', '--no-color'), before_target=('-u',),
        flags=frozenset('-e -f -k -n -q -d --append-domain --no-error --random-agent --hide-length'.split()),
        values={**options('-a -b -c -H -m -s -x --delay --exclude-length --timeout'), '-t': number},
    ),
    'nikto': SandboxTool(
        binary='/opt/nikto/program/nikto.pl', packages=('git', 'ca-certificates', 'perl', 'libnet-ssleay-perl', 'libjson-perl', 'libxml-writer-perl'),
        setup=NIKTO_INSTALL, fixed=('-nointeractive', '-ask', 'no'), before_target=('-h',),
        flags=frozenset('-ssl -nossl -no404'.split()), values=options('-Tuning -maxtime -timeout -Pause -Display -useragent'),
    ),
    'sqlmap': SandboxTool(
        binary='sqlmap', packages=('sqlmap',), fixed=('--batch', '--ignore-redirects', '--disable-coloring'), before_target=('-u',),
        flags=frozenset('--banner --columns --count --current-db --current-user --dbs --flush-session --fresh-queries --is-dba --random-agent --schema --smart --tables'.split()),
        values=options('-p -D -T -C -H --cookie --data --dbms --delay --level --method --retries --risk --technique --threads --timeout --user-agent'),
    ),
    'whatweb': SandboxTool(
        binary='whatweb', packages=('whatweb',), fixed=('--follow-redirect=never', '--color=never'),
        flags=frozenset('-v --no-errors'.split()), values=options('-a -c -H -t -U --open-timeout --read-timeout'),
    ),
    'wafw00f': SandboxTool(
        binary='wafw00f', packages=('wafw00f',), fixed=('--noredirect', '--no-colors'),
        flags=frozenset('-a -v'.split()), values=options('-T'),
    ),
    'curl': SandboxTool(
        binary='curl', packages=('curl', 'ca-certificates'), single=True, fixed=('-q', '-g', '-sS', '--proto', '=http,https'),
        flags=frozenset('-i -I -k -s -S -v --compressed --http1.1 --http2'.split()),
        values={**options('-A -m -X -u --data-raw'), **{name: inline for name in ('-H', '-d', '--data-binary')}},
    ),
    'wget': SandboxTool(
        binary='wget', packages=('wget', 'ca-certificates'), single=True, fixed=('--no-config', '--max-redirect=0', '--tries=1', '-O', '-'),
        flags=frozenset('-q -S -nv --no-check-certificate'.split()), values=options('-T -U --header --method --post-data --body-data'),
    ),
}

TOOL_NAMES: Tuple[str, ...] = tuple(TOOLS)


def refused(name: str, token: str) -> InvalidValueError:
    tool = TOOLS[name]
    known = ' '.join([*tool.modes, *sorted({*tool.flags, *tool.values, *([tool.wordlist] if tool.wordlist else [])})])

    return InvalidValueError(f'{name} is not run with {token!r} here. Accepted options: {known}', details={'field': 'args'})


def parse(name: str, args: str) -> Tuple[List[str], Optional[str]]:
    """
    The options of a tool, checked, and the wordlist they name.

    Raises:
        InvalidValueError: An option is not accepted or has no value.
    """

    tool = TOOLS[name]

    if '\0' in args:
        raise InvalidValueError('The options hold a null byte', details={'field': 'args'})

    try:
        tokens = shlex.split(args)

    except ValueError as error:
        raise InvalidValueError(f'The options cannot be read: {error}', details={'field': 'args'}) from None

    values = {**tool.values, **({tool.wordlist: readable} if tool.wordlist else {})}
    found: List[str] = []
    wordlist: Optional[str] = None

    if tool.modes:
        found.append(tokens.pop(0) if tokens and tokens[0] in tool.modes else tool.modes[0])

    while tokens:
        token = tokens.pop(0)
        option, joined, value = token.partition('=')

        if token in tool.flags:
            found.append(token)
            continue

        if token in values:
            if not tokens:
                raise InvalidValueError(f'{token} needs a value', details={'field': 'args'})

            option, value = token, tokens.pop(0)

        elif joined and option.startswith('--') and option in values:
            pass

        elif not token.startswith('--') and len(token) > 2 and token[:2] in values and accepts(values[token[:2]], token[2:]):
            option, value = token[:2], token[2:]

        elif tool.wordlist == '' and wordlist is None and not token.startswith('-'):
            wordlist = readable(token)
            continue

        else:
            raise refused(name, token)

        value = values[option](value)

        if option == tool.wordlist:
            wordlist = value

        elif option.startswith('--'):
            found.append(f'{option}={value}')

        elif name == 'nmap':
            found.append(f'{option}{value}')

        else:
            found += [option, value]

    return found, wordlist


def command_line(name: str, args: str, target: str, port: Optional[int] = None) -> List[str]:
    """
    The full argument list of a run.

    Args:
        name: A tool of `TOOLS`.
        args: The options asked for.
        target: The URL or host, already checked against the scope.
        port: The only port nmap may try.

    Raises:
        InvalidValueError: An option is not accepted.
    """

    tool = TOOLS[name]
    found, wordlist = parse(name, args)

    if port is not None and not tool.web:
        if any(item == '-F' or item.startswith(('-p', '--top-ports')) for item in found):
            raise InvalidValueError('The target names its port, so leave the port options out', details={'field': 'args'})

        found.append(f'-p{port}')

    line = [tool.binary, *found, *tool.fixed]

    if tool.wordlist:
        line += [tool.wordlist, wordlist or WORDLIST]

    if tool.wordlist == '':
        return [tool.binary, target, wordlist or WORDLIST, *found, *tool.fixed]

    return [*line, *tool.before_target, target]
