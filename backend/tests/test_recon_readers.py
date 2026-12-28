"""
Recon readers: what DNS, registration, archive, page and certificate
answers are taken to mean, and that no answer is never "missing".
"""

import json

from datetime import datetime, timezone

import pytest

from app.core.assets.certificates import Certificate
from app.core.recon.archive import read_archive
from app.core.recon.dns_records import dmarc_check, read_zone, spf_check, spf_lookup_check, spf_lookup_count, spf_record_of, zone_checks
from app.core.recon.exposure import exposure_check
from app.core.recon.names import is_public_name
from app.core.recon.page import header_checks, page_technologies, page_title
from app.core.recon.registration import read_registration, registration_checks
from app.core.recon.takeover import takeover_check
from app.core.recon.tls import Tls, covers, tls_checks


@pytest.mark.parametrize('texts, state', [
    (None, 'unknown'), ([], 'warn'), (['v=spf1 -all'], 'ok'), (['v=spf1 include:a.test ~all'], 'ok'), (['v=spf1 +all'], 'bad'), (['v=spf1 all'], 'bad'),
    (['v=spf1 ?all'], 'warn'), (['v=spf1 mx'], 'warn'), (['v=spf1 redirect=a.test'], 'ok'), (['v=spf1 -all', 'v=spf1 mx -all'], 'bad'), (['v=spf10 x'], 'warn'),
])
def test_spf(texts, state) -> None:
    assert spf_check(texts).state == state


@pytest.mark.parametrize('texts, inherited, state', [
    (None, False, 'unknown'), ([], False, 'warn'), (['v=DMARC1; p=none'], False, 'warn'), (['v=DMARC1;p=reject'], False, 'ok'),
    (['v=DMARC1; p=reject; sp=none'], True, 'warn'), (['v=DMARC1; p=reject; sp=none'], False, 'ok'), (['v=DMARC1; p=quarantine; pct=20'], False, 'warn'),
])
def test_dmarc(texts, inherited, state) -> None:
    assert dmarc_check(texts, inherited).state == state


def test_a_silent_dns_reports_nothing_missing() -> None:
    zone = read_zone('a.lab.com', 'lab.com', lambda name, kind: None)

    assert {check.state for check in zone_checks(zone)} == {'unknown'}


def test_revoked_keys_are_not_dkim_keys_and_dmarc_is_inherited() -> None:
    answers = {('_dmarc.lab.com', 'TXT'): ['v=DMARC1; p=reject'], ('default._domainkey.a.lab.com', 'TXT'): ['v=DKIM1; p='], ('k1._domainkey.a.lab.com', 'TXT'): ['v=DKIM1; k=rsa; p=MIIB']}
    zone = read_zone('a.lab.com', 'lab.com', lambda name, kind: answers.get((name, kind), []))

    assert zone.inherited and zone.dmarc and zone.dkim == ['k1']


@pytest.mark.parametrize('record, included, count', [
    ('v=spf1 -all', {}, 0),
    ('v=spf1 ip4:1.2.3.4 ip6:::1 -all', {}, 0),
    ('v=spf1 a mx ptr exists:foo.test -all', {}, 4),
    ('v=spf1 a:other.test/24 mx:other.test -all', {}, 2),
    ('v=spf1 include:a.test -all', {'a.test': 'v=spf1 mx -all'}, 2),
    ('v=spf1 redirect=a.test', {'a.test': 'v=spf1 mx ptr -all'}, 3),
    ('v=spf1 include:a.test include:b.test -all', {'a.test': 'v=spf1 mx -all', 'b.test': 'v=spf1 ptr -all'}, 4),
    ('v=spf1 include:a.test -all', {'a.test': 'v=spf1 include:a.test -all'}, 2),
])
def test_spf_lookup_count(record, included, count) -> None:
    """
    `include`, `a`, `mx`, `ptr` and `exists` cost one lookup each,
    `redirect` follows into the record it names, and a chain that loops
    back on a name already seen is not counted twice.
    """

    assert spf_lookup_count(record, lambda name, kind: [included[name]] if name in included else []) == count


def test_spf_lookup_count_does_not_run_away_on_a_long_chain() -> None:
    """
    A record whose `include` chain goes deeper than the names Phantom
    follows stops there instead of asking forever.
    """

    def answer(name: str, kind: str):
        index = int(name.split('.', 1)[0][1:])

        return [f'v=spf1 include:s{index + 1}.test -all']

    assert spf_lookup_count('v=spf1 include:s0.test -all', answer) <= 21


@pytest.mark.parametrize('record, count, state', [
    (None, None, None),
    ('v=spf1 -all', 9, 'ok'),
    ('v=spf1 -all', 10, 'ok'),
    ('v=spf1 -all', 11, 'bad'),
])
def test_spf_lookup_check(record, count, state) -> None:
    check = spf_lookup_check(record, count)

    assert (check.state if check is not None else None) == state


def test_a_record_within_the_limit_is_reported_apart_from_a_duplicate() -> None:
    """
    `zone_checks` adds the lookup check beside `spf_check`'s own
    syntax check, but only when there is one record to count.
    """

    zone = read_zone('a.lab.com', 'lab.com', lambda name, kind: {'TXT': ['v=spf1 mx -all']}.get(kind, []))

    assert {(check.id, check.state) for check in zone_checks(zone)} >= {('dns.spf', 'ok'), ('dns.spf_lookups', 'ok')}

    duplicate = read_zone('a.lab.com', 'lab.com', lambda name, kind: {'TXT': ['v=spf1 -all', 'v=spf1 mx -all']}.get(kind, []))

    assert spf_record_of(duplicate.records.get('TXT')) is None
    assert not any(check.id == 'dns.spf_lookups' for check in zone_checks(duplicate))


def test_registration_reads_dates_and_leaves_people_out() -> None:
    found = read_registration({
        'objectClassName': 'domain', 'ldhName': 'LAB.COM', 'events': [{'eventAction': 'expiration', 'eventDate': '2027-01-05T00:00:00Z'}], 'nameservers': [{'ldhName': 'NS1.LAB.COM.'}],
        'entities': [{'roles': ['registrant'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'A Person']]]}, {'roles': ['registrar'], 'vcardArray': ['vcard', [['fn', {}, 'text', 'Names Ltd']]]}],
    })

    assert found['registrar'] == 'Names Ltd' and found['nameservers'] == ['ns1.lab.com'] and 'A Person' not in json.dumps(found)
    assert registration_checks(found, datetime(2026, 12, 24, tzinfo=timezone.utc))[0].state == 'warn'
    assert registration_checks(found, datetime(2027, 2, 1, tzinfo=timezone.utc))[0].state == 'bad'
    assert registration_checks(found, datetime(2026, 1, 1, tzinfo=timezone.utc)) == []

    with pytest.raises(ValueError):
        read_registration({'errorCode': 404})


def test_archive_puts_notable_addresses_first_and_drops_the_rest() -> None:
    rows = [['original', 'statuscode', 'timestamp'], ['http://lab.com/', '200', '20200101000000'], ['http://lab.com/a.png', '200', '20200101000000'], ['http://lab.com/find?q=1', '200', '20210501000000'],
            ['http://lab.com/db.sql', '200', '20190301000000'], ['http://notlab.com/x', '200', '20190301000000']]
    found = read_archive('lab.com', json.dumps(rows))

    assert [item['url'] for item in found['urls']] == ['http://lab.com/db.sql', 'http://lab.com/find?q=1', 'http://lab.com/']
    assert found['urls'][0]['seen'] == '2019-03' and found['total'] == 3
    assert read_archive('lab.com', '')['urls'] == []


def test_page_reads_technologies_and_headers() -> None:
    body = '<title> Lab &amp; Co </title><meta name="generator" content="WordPress 6.4.2"><script src="/js/jquery-3.6.0.min.js"></script>'
    found = {item.name: item.version for item in page_technologies([('Server', 'nginx/1.25.3')], body)}

    assert page_title(body) == 'Lab & Co'
    assert found['WordPress'] == '6.4.2' and found['jQuery'] == '3.6.0' and found['nginx'] == '1.25.3'

    html = [('Content-Type', 'text/html')]
    ids = lambda url, status, headers: {check.id.split(':')[0] for check in header_checks(url, status, headers, [])}

    assert ids('https://lab.com/', 200, html) == {'web.hsts', 'web.csp', 'web.framing', 'web.nosniff'}
    assert ids('https://127.0.0.1/', 302, html) == set()
    assert ids('http://lab.com/', 200, [*html, ('Content-Security-Policy', "frame-ancestors 'self'"), ('X-Content-Type-Options', 'nosniff')]) == set()


def test_an_angular_app_s_version_wins_over_its_versionless_mark() -> None:
    found = {item.name: item.version for item in page_technologies([], '<app-root ng-version="15.0.0"></app-root>')}

    assert found['Angular'] == '15.0.0'


def test_takeover_is_a_lead_only_with_evidence() -> None:
    said = takeover_check('docs.lab.com', 'lab.github.io', True, "<p>There isn't a GitHub Pages site here.</p>")

    assert said is not None and said.suspected and said.severity == 'high'
    assert takeover_check('docs.lab.com', 'lab.github.io', True, 'Welcome') is None
    assert takeover_check('docs.lab.com', 'lab.github.io', True, None) is None
    assert takeover_check('app.lab.com', 'lab.azurewebsites.net', False, None) is not None
    assert takeover_check('app.lab.com', 'lab.azurewebsites.net', True, None) is None
    assert takeover_check('app.lab.com', 'other.lab.com', False, None) is None


@pytest.mark.parametrize('cname, body', [
    ('lab.herokuapp.com', "There's nothing here, yet."),
    ('lab.myshopify.com', 'Sorry, this shop is currently unavailable.'),
    ('lab.tumblr.com', "Whatever you were looking for doesn't currently exist at this address"),
    ('lab.fastly.net', 'Fastly error: unknown domain: lab.com'),
    ('lab.zendesk.com', 'Help Center Closed'),
    ('lab.uservoice.com', 'This UserVoice subdomain is currently available!'),
    ('lab.webflow.io', "The page you are looking for doesn't exist or has been moved."),
    ('lab.statuspage.io', 'You are being redirected'),
    ('lab.unbouncepages.com', 'The requested URL was not found on this server.'),
    ('lab.createsend.com', 'Trying to access your account?'),
])
def test_more_takeover_services_are_each_a_lead_on_their_own_tell(cname, body) -> None:
    """
    Each service added beside the original set is matched by its own
    CNAME suffix and recognised by the exact text its page shows for a
    name nobody claims.
    """

    found = takeover_check('app.lab.com', cname, True, f'<html><body>{body}</body></html>')

    assert found is not None and found.suspected
    assert takeover_check('app.lab.com', cname, True, 'Welcome to our site') is None


@pytest.mark.parametrize('port, service', [(6379, 'redis'), (27017, 'mongodb'), (2375, 'docker'), (11211, 'memcached'), (9200, 'elasticsearch')])
def test_an_exposed_service_is_a_suspected_lead(port, service) -> None:
    """
    A port that answers as one of the services that should rarely be
    reachable at all is a suspected lead, by its exact port and name;
    a name that does not match what is listed there is not reported,
    and nor is an ordinary web port.
    """

    found = exposure_check(port, service)

    assert found is not None and found.suspected and found.id == f'exposure:{port}' and found.severity == 'high'
    assert exposure_check(port, 'unknown') is None


def test_telnet_is_a_lighter_lead_than_a_credential_free_data_store() -> None:
    assert exposure_check(23, 'telnet').severity == 'medium'
    assert exposure_check(80, 'http') is None
    assert exposure_check(2376, 'docker-tls') is None


def test_tls_judges_name_trust_and_versions() -> None:
    certificate = Certificate(fingerprint='f', subject='lab.com', issuer='CA', self_signed=False, not_before='2026-01-01T00:00:00+00:00', not_after='2027-06-01T00:00:00+00:00', names=['lab.com', '*.lab.com'])
    now = datetime(2026, 12, 24, tzinfo=timezone.utc)
    good = Tls(certificate=certificate, trusted=True, versions={'TLS 1.0': None, 'TLS 1.2': True}, legacy_exchange=False)

    assert covers(good, 'a.lab.com') and not covers(good, 'a.b.lab.com') and not covers(good, '127.0.0.1')
    assert [check.state for check in tls_checks(good, 'lab.com', 443, now)] == ['ok']

    poor = Tls(certificate=certificate, versions={'TLS 1.0': True, 'TLS 1.2': True}, legacy_exchange=True)

    assert {check.id for check in tls_checks(poor, 'other.com', 443, now)} == {'tls.trust:443', 'tls.name:443', 'tls.versions:443', 'tls.secrecy:443'}
    assert 'tls.expiry:443' in {check.id for check in tls_checks(good, 'lab.com', 443, datetime(2028, 1, 1, tzinfo=timezone.utc))}


def test_a_weak_cipher_accepted_is_flagged_by_name() -> None:
    """
    `weak_ciphers` holds the cipher actually negotiated for each group
    tried alone; one that stayed None asked nothing of the service, so
    it is not reported as a problem.
    """

    certificate = Certificate(fingerprint='f', subject='lab.com', issuer='CA', self_signed=False, not_before='2026-01-01T00:00:00+00:00', not_after='2027-06-01T00:00:00+00:00', names=['lab.com'])
    now = datetime(2026, 12, 24, tzinfo=timezone.utc)

    clean = Tls(certificate=certificate, trusted=True, versions={'TLS 1.2': True}, weak_ciphers={'null': None})

    assert [check.state for check in tls_checks(clean, 'lab.com', 443, now)] == ['ok']

    poor = Tls(certificate=certificate, trusted=True, versions={'TLS 1.2': True}, weak_ciphers={'null': 'ADH-AES256-GCM-SHA384'})
    found = {check.id: check for check in tls_checks(poor, 'lab.com', 443, now)}

    assert set(found) == {'tls.cipher-null:443'}
    assert found['tls.cipher-null:443'].state == 'bad'
    assert 'ADH-AES256-GCM-SHA384' in found['tls.cipher-null:443'].title


def test_internal_names_are_not_public() -> None:
    assert is_public_name('shop.example.com')
    assert not any(is_public_name(name) for name in ('127.0.0.1', '::1', 'localhost', 'db.internal', 'app.test', 'printer.local'))
