"""
The DNS records of a name, and what they say about its mail and zone.

Asked through the system's resolver. A question that got no answer
(timeout, refused) is None, never an empty list, so a missing record is
only reported when the DNS said it is missing.
"""

import re

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

import dns.exception
import dns.resolver

from app.core.recon.checks import Check


LIFETIME = 5.0

TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA')

DKIM_SELECTORS = ('default', 'google', 'selector1', 'selector2', 'k1', 'k2', 's1', 's2', 'dkim', 'mail', 'smtp', 'mandrill', 'fm1', 'zoho')

SPF_LOOKUP_LIMIT = 10

SPF_LOOKUP_KINDS = ('include', 'a', 'mx', 'ptr', 'exists')

SPF_NAMES_FOLLOWED = 20

Answers = Optional[List[str]]

Ask = Callable[[str, str], Answers]


def ask(name: str, kind: str) -> Answers:
    """
    The records of one type as text; [] when there are none, None when
    the question was not answered.
    """

    resolver = dns.resolver.Resolver()
    resolver.lifetime = LIFETIME

    try:
        answer = resolver.resolve(name, kind)

    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []

    except (dns.exception.DNSException, OSError, UnicodeError):
        return None

    if kind == 'TXT':
        return [b''.join(item.strings).decode('utf-8', 'replace') for item in answer]

    return [item.to_text().rstrip('.') if kind in ('CNAME', 'NS') else item.to_text() for item in answer]


@dataclass
class Zone:
    """
    What the DNS answered about a name.

    Attributes:
        records: Answers by type.
        dmarc: DMARC texts, and whether they are those of the parent
            domain.
        dkim: Selectors that publish a key; None when no question about
            them was answered.
        caa: CAA records of the name or its registrable domain.
        signed: Whether the domain is signed (a DS record at its parent).
        spf_lookups: DNS lookups the name's SPF record spends through
            `include`, `a`, `mx`, `ptr`, `exists` and `redirect` (RFC 7208
            4.6.4); None when there is no single record to count.
    """

    records:     Dict[str, Answers] = field(default_factory=dict)
    dmarc:       Answers = None
    inherited:   bool = False
    dkim:        Answers = None
    caa:         Answers = None
    signed:      Optional[bool] = None
    spf_lookups: Optional[int] = None


def read_zone(name: str, domain: str, question: Ask = ask) -> Zone:
    """
    Ask everything about a name; `domain` is its registrable domain.
    """

    zone = Zone(records={kind: question(name, kind) for kind in TYPES})
    zone.dmarc = question(f'_dmarc.{name}', 'TXT')

    if zone.dmarc == [] and name != domain:
        zone.dmarc = question(f'_dmarc.{domain}', 'TXT')
        zone.inherited = True

    keys = {selector: question(f'{selector}._domainkey.{name}', 'TXT') for selector in DKIM_SELECTORS}
    zone.dkim = None if all(answer is None for answer in keys.values()) else [selector for selector, answer in keys.items() if any(re.search(r'(?:^|;)\s*p=\s*[A-Za-z0-9+/]', text) for text in answer or [])]

    zone.caa = zone.records.get('CAA')

    if zone.caa == [] and name != domain:
        zone.caa = question(domain, 'CAA')

    signed = question(domain, 'DS')
    zone.signed = None if signed is None else bool(signed)

    record = spf_record_of(zone.records.get('TXT'))

    if record is not None:
        zone.spf_lookups = spf_lookup_count(record, question)

    return zone


def spf_record_of(texts: Answers) -> Optional[str]:
    """
    The one `v=spf1` record of a name's TXT answers, or None when there
    is not exactly one.
    """

    if texts is None:
        return None

    records = [text for text in texts if re.match(r'v=spf1(\s|$)', text, re.I)]

    return records[0] if len(records) == 1 else None


def spf_lookup_count(record: str, question: Ask, seen: Optional[set] = None) -> int:
    """
    DNS lookups evaluating `record` spends: one each for `include`, `a`,
    `mx`, `ptr`, `exists` and the `redirect` modifier (RFC 7208 4.6.4; a
    resolved `mx` or `ptr`'s own further lookups are not counted, the
    common simplification most checkers make), each of `include` and
    `redirect` adding whatever the record they name itself spends. A
    name already followed, or past 20 followed in all, is not asked
    again, so a record that loops or chains deep cannot run away.
    """

    seen = seen if seen is not None else set()
    count = 0
    redirect_to = None

    for raw in record.split()[1:]:
        term = raw.lstrip('+-~?')
        lowered = term.lower()
        kind = re.split(r'[:/]', lowered, 1)[0]

        if kind in SPF_LOOKUP_KINDS:
            count += 1

            if kind == 'include' and ':' in term:
                count += _spf_lookups_of(term.split(':', 1)[1], question, seen)

        elif lowered.startswith('redirect='):
            count += 1
            redirect_to = term.split('=', 1)[1]

    if redirect_to:
        count += _spf_lookups_of(redirect_to, question, seen)

    return count


def _spf_lookups_of(name: str, question: Ask, seen: set) -> int:
    """
    `spf_lookup_count` of the record a name reached through `include` or
    `redirect` publishes, or 0 when it publishes none.
    """

    key = name.lower()

    if key in seen or len(seen) >= SPF_NAMES_FOLLOWED:
        return 0

    seen.add(key)
    record = spf_record_of(question(name, 'TXT'))

    return 0 if record is None else spf_lookup_count(record, question, seen)


def spf_lookup_check(record: Optional[str], count: Optional[int]) -> Optional[Check]:
    """
    Whether the record's chain stays within the 10 DNS lookups RFC 7208
    allows; past that, many receivers treat it as broken and stop
    checking it. None when there is no single record to count —
    `spf_check` already covers that.
    """

    if record is None or count is None:
        return None

    if count > SPF_LOOKUP_LIMIT:
        return Check(
            'dns.spf_lookups', f'SPF spends {count} DNS lookups', 'bad',
            f'RFC 7208 allows {SPF_LOOKUP_LIMIT}; past that, many receivers treat the record as broken and stop checking it ({record}).',
            fix='Flatten an include into ip4/ip6 ranges, or drop one that is no longer needed, until the chain stays at or under the limit.',
            severity='medium', cwe='CWE-290',
        )

    return Check('dns.spf_lookups', 'SPF stays within the lookup limit', 'ok', f'{count} of {SPF_LOOKUP_LIMIT} DNS lookups used')


def spf_check(texts: Answers) -> Check:
    if texts is None:
        return Check('dns.spf', 'SPF was not checked', 'unknown', 'The DNS did not answer the question.')

    records = [text for text in texts if re.match(r'v=spf1(\s|$)', text, re.I)]
    weak = {'severity': 'low', 'cwe': 'CWE-290'}

    if not records:
        return Check('dns.spf', 'No SPF record', 'warn', 'Nothing says which servers may send mail for this name, so a forged sender is harder to refuse.',
                     fix='Publish one SPF record that lists the servers that send mail and ends in -all; if the name sends none, publish "v=spf1 -all".', **weak)

    if len(records) > 1:
        return Check('dns.spf', 'More than one SPF record', 'bad', f'{len(records)} records are published; receivers treat that as an error and SPF protects nothing.',
                     fix='Join them into one record.', **weak)

    record = records[0]
    everything = re.search(r'(?:^|\s)([+?~-]?)all(?:\s|$)', record, re.I)

    if everything and everything[1] in ('', '+'):
        return Check('dns.spf', 'SPF allows every server', 'bad', record, fix='End the record in -all instead of +all.', **{**weak, 'severity': 'medium'})

    if (everything and everything[1] == '?') or (not everything and not re.search(r'\sredirect=', record, re.I)):
        return Check('dns.spf', 'SPF does not refuse unlisted servers', 'warn', record, fix='End the record in -all, or ~all while you check the list.', **weak)

    return Check('dns.spf', 'SPF is set', 'ok', record)


def dmarc_check(texts: Answers, inherited: bool) -> Check:
    if texts is None:
        return Check('dns.dmarc', 'DMARC was not checked', 'unknown', 'The DNS did not answer the question.')

    record = next((text for text in texts if re.match(r'v=DMARC1\s*(;|$)', text, re.I)), None)
    weak = {'severity': 'low', 'cwe': 'CWE-290'}

    if record is None:
        return Check('dns.dmarc', 'No DMARC record', 'warn', 'Receivers are not told what to do with mail that forges this name.',
                     fix='Publish a DMARC record at _dmarc with p=quarantine or p=reject; start with p=none and reports if you do not know every sender yet.', **weak)

    tags = {name.strip().lower(): value.strip() for name, _, value in (part.partition('=') for part in record.split(';'))}
    policy = (tags.get('sp') if inherited else None) or tags.get('p') or 'none'

    if policy.lower() not in ('quarantine', 'reject'):
        return Check('dns.dmarc', 'DMARC only watches', 'warn', record, fix='Once the reports show no missing sender, move the policy to quarantine and then reject.', **weak)

    if tags.get('pct', '100') != '100':
        return Check('dns.dmarc', f'DMARC covers {tags["pct"]}% of the mail', 'warn', record, fix='Raise pct to 100.', **weak)

    return Check('dns.dmarc', f'DMARC is set to {policy.lower()}', 'ok', record)


def zone_checks(zone: Zone) -> List[Check]:
    """
    The mail and zone conclusions.
    """

    checks = [spf_check(zone.records.get('TXT')), dmarc_check(zone.dmarc, zone.inherited)]
    lookup_check = spf_lookup_check(spf_record_of(zone.records.get('TXT')), zone.spf_lookups)

    if lookup_check is not None:
        checks.append(lookup_check)

    if zone.dkim:
        checks.append(Check('dns.dkim', 'DKIM keys found', 'ok', f'Selectors: {", ".join(zone.dkim)}'))
    elif zone.dkim is not None:
        checks.append(Check('dns.dkim', 'No DKIM key under the usual names', 'info', 'A key can have any name, so this does not mean there is none.'))

    if zone.caa:
        checks.append(Check('dns.caa', 'CAA limits who issues certificates', 'ok', '; '.join(zone.caa)[:400]))
    elif zone.caa is not None:
        checks.append(Check('dns.caa', 'No CAA record', 'info', 'Any certificate authority may issue for this name.'))

    if zone.signed is not None:
        checks.append(Check('dns.dnssec', 'DNSSEC is on', 'ok') if zone.signed else Check('dns.dnssec', 'DNSSEC is off', 'info', 'The parent zone has no DS record for the domain.'))

    return checks
