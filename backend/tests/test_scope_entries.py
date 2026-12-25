"""
Typed scope entries on their own: kinds read from text, normalization
that never widens, URL prefixes at segment boundaries, dates, legacy
rules carried over without losing an exclusion, and validation.
"""

from datetime import date

import pytest

from app.core.exceptions import InvalidValueError
from app.core.scope_entries import ScopeEntry, detect_kind, effective_rules, entries_from_rules, entry_from, parse_url


@pytest.mark.parametrize('text, kind', [
    ('api.example.com', 'host'),
    ('*.example.com', 'wildcard'),
    ('10.0.0.5', 'ip'),
    ('2001:db8::1', 'ip'),
    ('10.0.0.0/24', 'cidr'),
    ('https://app.example.com/api/', 'url'),
    ('com.example.app', 'host'),
    ('*example.com', 'other'),
    ('ftp://files.example.com/', 'other'),
    ('Any asset owned by Example', 'other'),
])
def test_kinds_are_read_from_text(text: str, kind: str) -> None:
    assert detect_kind(text) == kind


def test_urls_normalize_without_widening() -> None:
    prefix = parse_url('HTTPS://App.Example.com:443/api/../api//v1/')

    assert prefix.text() == 'https://app.example.com/api/v1/'
    assert prefix.covers(parse_url('https://app.example.com/api/v1/users'))
    assert not prefix.covers(parse_url('https://app.example.com/api/v10'))
    assert not prefix.covers(parse_url('http://app.example.com/api/v1/users'))
    assert not prefix.covers(parse_url('https://app.example.com:8443/api/v1/users'))
    assert parse_url('https://app.example.com/api').covers(parse_url('https://app.example.com/api/x'))
    assert not parse_url('https://app.example.com/api').covers(parse_url('https://app.example.com/apix'))
    assert parse_url('https://xn--bcher-kva.example/').host == 'xn--bcher-kva.example'
    assert parse_url('https://bücher.example/').host == 'xn--bcher-kva.example'


def test_entries_keep_the_provider_wording_and_dates() -> None:
    entry = entry_from({'value': '*.Example.com', 'effect': 'include', 'eligibility': 'eligible', 'source': 'import:hackerone', 'note': 'All subdomains except staging', 'ends_on': '2026-12-31'})

    assert (entry.kind, entry.value, entry.eligibility, entry.source) == ('wildcard', '*.example.com', 'eligible', 'import:hackerone')
    assert entry.in_effect(date(2026, 12, 31)) and not entry.in_effect(date(2027, 1, 1))
    assert entry_from({'value': 'com.example.app', 'kind': 'app'}).kind == 'app'


def test_effective_rules_follow_dates_and_kinds() -> None:
    entries = [
        ScopeEntry('*.example.com', 'wildcard'),
        ScopeEntry('staging.example.com', 'host', effect='exclude'),
        ScopeEntry('https://app.example.com/admin/', 'url', effect='exclude'),
        ScopeEntry('https://partner.test/api/', 'url'),
        ScopeEntry('com.example.app', 'app'),
        ScopeEntry('beta.example.org', 'host', starts_on=date(2026, 12, 10)),
    ]

    assert effective_rules(entries, date(2026, 12, 1)) == {
        'in': ['*.example.com'], 'out': ['staging.example.com'],
        'in_urls': ['https://partner.test/api/'], 'out_urls': ['https://app.example.com/admin/'],
    }
    assert 'beta.example.org' in effective_rules(entries, date(2026, 12, 10))['in']


def test_legacy_rules_keep_every_exclusion() -> None:
    entries = entries_from_rules({'in': ['example.com', '*example.org'], 'out': ['*admin*']})
    rules = effective_rules(entries, date(2026, 12, 1))

    assert rules['in'] == ['example.com'] and rules['out'] == ['*admin*']
    assert {entry.kind for entry in entries} == {'host', 'other'}


@pytest.mark.parametrize('data', [
    {'value': ''},
    {'value': 'example.com', 'kind': 'cidr'},
    {'value': '*example.com', 'kind': 'wildcard'},
    {'value': 'example.com', 'kind': 'planet'},
    {'value': 'ftp://x.test/', 'kind': 'url'},
    {'value': 'example.com', 'eligibility': 'maybe'},
    {'value': 'example.com', 'source': 'scraped'},
    {'value': 'example.com', 'starts_on': '2026-12-10', 'ends_on': '2026-12-01'},
])
def test_malformed_entries_are_refused(data) -> None:
    with pytest.raises(InvalidValueError):
        entry_from(data)


def test_a_host_keeps_its_port() -> None:
    """
    `host:port` is a network entry of its host's kind, enforced as typed
    whatever the scheme.
    """

    found = {value: entry_from({'value': value}).to_json() for value in ('127.0.0.1:8098', 'a.test:8443', '*.a.test:80', '[::1]:8000')}

    assert {value: entry['kind'] for value, entry in found.items()} == {'127.0.0.1:8098': 'ip', 'a.test:8443': 'host', '*.a.test:80': 'wildcard', '[::1]:8000': 'ip'}
    assert all(entry['value'] == value for value, entry in found.items())
    assert effective_rules([entry_from({'value': 'a.test:8443'})], date(2026, 12, 1))['in'] == ['a.test:8443']


@pytest.mark.parametrize('value', ['*example.com', 'a.*.example.com', '10.0.0.0/99'])
def test_a_broken_pattern_is_refused_not_kept_as_text(value: str) -> None:
    """
    A wildcard or range that matches nothing is an error, unless it is
    given as `other` on purpose.
    """

    with pytest.raises(InvalidValueError):
        entry_from({'value': value})

    assert entry_from({'value': value, 'kind': 'other'}).kind == 'other'
    assert entry_from({'value': 'Our iOS app'}).kind == 'other'


@pytest.mark.parametrize('value', ['999.1.1.1', '256.0.0.1', '127.0.0.1127.0.0.1', '10.0.0', '1.2.3.4.5:80', '::::', 'http://[bad', 'https://'])
def test_an_impossible_address_is_refused_not_kept_as_text(value: str) -> None:
    """
    A value that plainly tries to be an IP address or a URL but cannot be
    one is an error, not stored as free text.
    """

    with pytest.raises(InvalidValueError):
        entry_from({'value': value})


@pytest.mark.parametrize('value', ['Any host owned by Example', 'internal-network', 'com.example.app'])
def test_genuine_free_text_is_still_kept(value: str) -> None:
    """
    Text that attempts neither an address nor a URL is kept as before.
    """

    assert entry_from({'value': value}) is not None
