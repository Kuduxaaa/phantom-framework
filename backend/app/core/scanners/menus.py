"""
Menus: a POST form that only opens a page.

A site can keep its pages behind a list and a button instead of links:
the choice is posted and the answer redirects to the page. Such a form
looks the same as one that changes a setting or deletes a record, so it is
told apart twice: by what it is made of and what its words say, and then by
how a few of its choices answer. The words are English: a form whose
button or field names are written in another alphabet is left alone, and
a scan sends these forms only with `crawl.menus` on.
"""

import re

from typing import Any, Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import urlencode


MIN_CHOICES = 4
"""
Fewer choices are more often a setting (low, medium, high) than a menu.
"""

MAX_CHOICES = 300

PROBES = 3

CHANGES = {
    'activate', 'add', 'approve', 'archive', 'assign', 'ban', 'block', 'buy', 'cancel', 'change', 'clear', 'close',
    'confirm', 'create', 'currency', 'deactivate', 'delete', 'destroy', 'disable', 'drop', 'edit', 'enable', 'erase',
    'grant', 'install', 'invite', 'lang', 'language', 'level', 'locale', 'lock', 'logout', 'merge', 'move', 'order',
    'pay', 'permission', 'priority', 'publish', 'purge', 'reject', 'remove', 'rename', 'reset', 'restart', 'restore',
    'revoke', 'role', 'run', 'save', 'send', 'set', 'setting', 'settings', 'signout', 'state', 'status', 'stop',
    'subscribe', 'theme', 'timezone', 'transfer', 'unlock', 'unsubscribe', 'update', 'upgrade', 'vote', 'wipe',
}
"""
Words that say a form changes something.
"""

DESTROYS = {'deactivate', 'delete', 'destroy', 'disable', 'drop', 'erase', 'logout', 'purge', 'remove', 'reset', 'revoke', 'signout', 'uninstall', 'wipe'}
"""
A choice whose label starts with one of these is left out of a menu.
"""


class Menu(NamedTuple):
    name:    str
    choices: Tuple[Tuple[str, str], ...]
    fixed:   Tuple[Tuple[str, str], ...]


def words(text: str) -> List[str]:
    """
    The words of a label or a field name (`form_security_level`, `deleteUser`).
    """

    return re.findall(r'[a-z]+', re.sub(r'([a-z])([A-Z])', r'\1 \2', text).lower())


def says_change(text: str) -> bool:
    return not CHANGES.isdisjoint(words(text))


def menu_of(form: Dict[str, Any]) -> Optional[Menu]:
    """
    The menu a form is, or None: one list to choose from, hidden fields and
    a single button, posted as a plain form, with no word of a change.

    Args:
        form: A form of `LinkExtractor`, with its `controls`.
    """

    lists = [control for control in form['controls'] if control['type'] == 'select']
    buttons = [control for control in form['controls'] if control['type'] == 'submit']
    hidden = [control for control in form['controls'] if control['type'] == 'hidden']

    if form['method'] != 'POST' or form['enctype'] not in ('', 'application/x-www-form-urlencoded'):
        return None

    if len(lists) != 1 or len(buttons) > 1 or len(lists) + len(buttons) + len(hidden) != len(form['controls']) or not lists[0]['name']:
        return None

    said = [form['action'], *(text for control in form['controls'] for text in (control['name'], control['value'], control['label']))]

    if any(says_change(text) or not text.isascii() for text in said):
        return None

    choices: Dict[str, str] = {}

    for value, label in lists[0]['options']:
        if value and not (words(label) and words(label)[0] in DESTROYS):
            choices.setdefault(value, label)

    if len(choices) < MIN_CHOICES:
        return None

    fixed = tuple((control['name'], control['value']) for control in [*hidden, *buttons] if control['name'])

    return Menu(lists[0]['name'], tuple(choices.items()), fixed)


def body_of(menu: Menu, value: str) -> str:
    return urlencode([(menu.name, value), *menu.fixed])


def probes(menu: Menu) -> List[str]:
    """
    A few choices spread over the list: its ends are often headings.
    """

    count = len(menu.choices)

    return [menu.choices[count * part // (PROBES + 1)][0] for part in range(1, PROBES + 1)]
