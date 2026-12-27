"""
Signature engine.

Runs YAML detection signatures against the target. Signatures are prepared
by the runner as `inputs['signatures']` (already filtered and compiled), and
injection points published by earlier stages are merged into fuzzing
templates. A signature reports one finding for every place it matched, each
with only the matches of that place.
"""

import asyncio
import copy
import re
import time

from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.core.findings.weakness import weakness_of
from app.core.scanners.injection import expand_api_paths, expand_injection_paths, expand_json_injection, is_policy_check
from app.core.scanners.missing import MissingPaths
from app.core.scanners.selection import PRODUCTS, Product, answers_as, shown, split
from app.core.scanners.signature_scanner import SignatureScanner
from app.core.scanners.timing import control_url, is_timing_signature, reproduced, timing_candidate
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.http import ScanStopped
from app.engines.registry import engine_registry


MAX_EVIDENCE_MATCHES = 20

MAX_PLACES = 25


def strip_query(url: str) -> str:
    """
    Remove query string and fragment from a URL.

    Args:
        url: Absolute URL.

    Returns:
        URL with only scheme, host and path.
    """

    parts = urlsplit(url)

    return urlunsplit((parts.scheme, parts.netloc, parts.path, '', ''))



def by_place(matches: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    """
    Matches grouped by method and address without the query, in the order
    the places were first matched.
    """

    places: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

    for match in matches:
        key = (str(match.get('method') or 'GET').upper(), strip_query(str(match.get('url') or '')))
        places.setdefault(key, []).append(match)

    return list(places.values())


def answered_first(matches: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Matches of a site-wide weakness, the addresses that answered with data
    before those that refused, in an order every scan repeats.
    """

    return sorted(matches, key=lambda match: (int(match.get('status_code') or 0) >= 400, str(match.get('url') or '')))


def parameter_of(matches: List[Dict[str, Any]]) -> Optional[str]:
    """
    The query parameter that carried the payload of the first match, or
    None when it went elsewhere (a path, a header, a body).
    """

    if not matches:
        return None

    url, payload = str(matches[0].get('url') or ''), matches[0].get('payload')
    start = url.find(str(payload)) if payload else -1

    if start < 0:
        return None

    name = re.search(r'[?&]([^=&?#]+)=[^&]*$', url[:start])

    return name.group(1)[:200] if name else None


@engine_registry.register
class SignatureEngine(Engine):
    """
    Executes detection signatures.
    """

    name = 'signature'
    title = 'Signatures'
    description = 'Runs active detection signatures, fuzzing parameters discovered by earlier stages.'
    consumes = ('endpoints',)
    produces = ('findings', 'signature_coverage')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Run every prepared signature.

        Args:
            context: Shared scan context.

        Returns:
            Signature, match and error counters.
        """

        signatures: List[Dict[str, Any]] = context.inputs.get('signatures', [])
        endpoints = context.consume('endpoints')
        concurrency = int(context.config.get('http', {}).get('concurrency', 10))

        missing = MissingPaths(context.base_url, endpoints)
        options = context.config.get('signatures') or {}
        left_out: Dict[str, int] = {}

        if options.get('selection', 'smart') == 'smart' and not options.get('ids'):
            signatures, left_out = split(signatures, await self._absent_products(context, endpoints))

        if left_out:
            named = ', '.join(f'{name} {count}' for name, count in sorted(left_out.items(), key=lambda item: -item[1]))
            await context.log(f'Left out {sum(left_out.values())} signatures written for products this site does not run ({named}); the "all" selection runs them too')

        total = len(signatures)
        state = {'done': 0, 'matched': 0, 'errors': 0, 'skipped': 0}
        skip_reasons: Counter[str] = Counter()
        semaphore = asyncio.Semaphore(max(1, concurrency // 2))
        coverage: List[Dict[str, Any]] = []

        await context.log(f'Running {total} signatures against {context.base_url}')
        await context.progress(self.name, 0, total)

        async def execute(entry: Dict[str, Any]) -> None:
            """
            Run one signature and report its outcome.

            Args:
                entry: Prepared signature (pk, definition).
            """

            async with semaphore:
                definition = expand_injection_paths(copy.deepcopy(entry['definition']), endpoints, context.base_url)
                definition = expand_json_injection(definition, context.inputs.get('json_points') or [], context.base_url)
                definition = expand_api_paths(definition, context.inputs.get('api_paths') or [], context.base_url)
                scanner = SignatureScanner(http_client=context.http, concurrency=concurrency, oob=context.inputs.get('oob'), missing=missing)

                try:
                    result = await scanner.scan_with_signature(definition, context.base_url)

                except ScanStopped:
                    for matches in by_place(scanner.found)[:MAX_PLACES]:
                        await context.report(self._finding(entry, matches))

                    raise

                except Exception as error:
                    result = {'success': False, 'error': str(error)}

                finally:
                    await scanner.close()

                state['done'] += 1

                sig_id = definition.get('id') or ''
                sig_name = definition.get('name') or sig_id
                outcome = 'matched' if result.get('matched') else 'skipped' if result.get('skipped') else 'error' if result.get('success') is False else 'clean'

                coverage.append({
                    'id':      sig_id,
                    'name':    sig_name,
                    'outcome': outcome,
                    'severity': (definition.get('severity') or '').lower(),
                })

                if result.get('skipped'):
                    state['skipped'] += 1
                    skip_reasons[result.get('skip_reason') or 'unspecified'] += 1
                    await context.log(f'{definition.get("id")}: {result.get("error")}', 'warn')

                elif result.get('success') is False:
                    state['errors'] += 1
                    await context.log(f'{definition.get("id")}: {result.get("error")}', 'error')

                elif result.get('matched'):
                    state['matched'] += 1
                    places = [answered_first(result['results'])] if is_policy_check(definition) else by_place(result.get('results', []))
                    timing = is_timing_signature(definition)

                    for matches in places[:MAX_PLACES]:
                        if timing:
                            slow = timing_candidate(matches)

                            if slow is not None:
                                try:
                                    keep, confirmation = await self._confirm_timing(context, slow)

                                except ScanStopped:
                                    await context.report(self._finding(entry, matches))

                                    raise

                                if not keep:
                                    await context.log(f'{definition.get("id")}: the delay did not follow the payload at {strip_query(str(slow.get("url")))}; not reported', 'info')

                                    continue

                                if confirmation is not None:
                                    slow['timing'] = confirmation

                                    if confirmation.get('reproduced'):
                                        slow['confidence'] = 'firm'

                                matches = [slow, *(match for match in matches if match is not slow)]

                        await context.report(self._finding(entry, matches))

                    if len(places) > MAX_PLACES:
                        await context.log(f'{definition.get("id")}: matched in {len(places)} places; the first {MAX_PLACES} are recorded', 'warn')

                await context.progress(self.name, state['done'], total)

        # Every signature is waited for, also when the scan is stopped: one
        # that has already matched still records what it found.
        ended = await asyncio.gather(*(execute(entry) for entry in signatures), return_exceptions=True)
        stopped = next((error for error in ended if isinstance(error, BaseException)), None)

        if missing.spared:
            await context.log(f'{missing.spared} requests were not repeated: {len(missing)} addresses had already answered 404')

        if stopped is not None:
            raise stopped

        # Publish signature coverage for the research engine: which
        # signatures ran, against what, and what they found (matched,
        # clean, skipped or error). A model that suspects a problem the
        # signatures test can see that they were already tried and did not
        # match, instead of re-running the same payloads.
        context.publish('signature_coverage', coverage)

        return {
            'signatures': total,
            'not_repeated': missing.spared,
            'left_out':     left_out,
            'matched':    state['matched'],
            'errors':     state['errors'],
            'skipped':    state['skipped'],
            'skip_reasons': dict(skip_reasons),
        }

    async def _absent_products(self, context: ScanContext, endpoints: List[Any]) -> List[Product]:
        """
        The listed products this site does not run: nothing it sent shows
        them, and their own well-known address does not answer as them.

        Args:
            context: Shared scan context, for its paced and scoped client.
            endpoints: Paths the crawler found.

        Returns:
            Products whose signatures can be left out; none when the start
            page did not answer.
        """

        start = await context.http.request(method='GET', url=context.base_url)

        if not start.get('status_code'):
            return []

        root = urlunsplit((*urlsplit(context.base_url)[:2], '', '', ''))
        absent: List[Product] = []

        for product in PRODUCTS:
            if shown(product, [start], endpoints):
                continue

            if product.probe is not None and answers_as(product, await context.http.request(method='GET', url=root + product.probe)):
                continue

            absent.append(product)

        return absent

    async def _confirm_timing(self, context: ScanContext, match: Dict[str, Any]) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Time a slow match with its payload and with a harmless control,
        and decide whether the delay follows the payload.

        A control cannot always be built (the payload went to a header or
        a body, or the method is not GET) and a request may not answer; in
        those cases the finding is kept as it stands, unconfirmed. The
        caller only reaches here for a match whose own response was slow,
        so a match that fired on an error signature instead of the delay
        is never second-guessed by a timing check.

        Args:
            context: Shared scan context, for its paced and scoped client.
            match: The slowest match of one place.

        Returns:
            Whether to keep the finding, and the timing of the two
            requests when they were made (None when none was).
        """

        if str(match.get('method') or 'GET').upper() != 'GET':
            return True, None

        url = str(match.get('url') or '')
        control = control_url(url, match.get('payload'))

        if control is None:
            return True, None

        with_payload = await self._timed(context, url)
        baseline = await self._timed(context, control)

        if with_payload is None or baseline is None:
            return True, None

        confirmed = reproduced(with_payload, baseline)

        return confirmed, {
            'with_payload': round(with_payload, 2),
            'control':      round(baseline, 2),
            'reproduced':   confirmed,
        }

    @staticmethod
    async def _timed(context: ScanContext, url: str) -> Optional[float]:
        """
        Seconds one GET to a URL took, or None when it did not answer.

        Args:
            context: Shared scan context.
            url: The URL to request.

        Returns:
            Wall-clock seconds, or None.
        """

        start = time.monotonic()

        try:
            response = await context.http.request('GET', url)

        except ScanStopped:
            raise

        except Exception:
            return None

        if response.get('error') and not response.get('status_code'):
            return None

        return time.monotonic() - start

    @staticmethod
    def _finding(entry: Dict[str, Any], matches: List[Dict[str, Any]]) -> FindingReport:
        """
        Build a finding report from a signature's matches in one place.

        Args:
            entry: Prepared signature (pk, definition).
            matches: The matches, of one method and address.

        Returns:
            Finding report.
        """

        definition = entry['definition']
        metadata = definition.get('metadata') or {}
        first_url = matches[0].get('url', '') if matches else ''

        evidence = {
            'matches': [
                {
                    'url':         match.get('url'),
                    'method':      match.get('method'),
                    'status_code': match.get('status_code'),
                    'payload':     match.get('payload'),
                    'payloads':    match.get('payloads'),
                    'extracted':   match.get('extracted'),
                    'headers':     match.get('headers') or None,
                    'reflection':  match.get('reflection'),
                }
                for match in matches[:MAX_EVIDENCE_MATCHES]
            ],
            'total_matches': len(matches),
            'signature_id':  definition.get('id'),
        }

        if metadata.get('limitations'):
            evidence['limitations'] = str(metadata['limitations']).strip()[:2000]

        if matches and matches[0].get('timing'):
            evidence['timing'] = matches[0]['timing']

        title = str(definition.get('name') or definition.get('id'))
        description = (definition.get('description') or '').strip() or None
        remediation = metadata.get('remediation')
        known = weakness_of(metadata.get('cwe_id'), definition.get('id') if entry.get('builtin') else None)

        if known is not None and entry.get('builtin'):
            place = f'{matches[0].get("method") or "GET"} {urlsplit(first_url).path or "/"}' if first_url else 'this host'
            title = f'{known.name}: {place}'
            description = known.meaning
            evidence['signature'] = str(definition.get('name') or definition.get('id'))

        if known is not None and not remediation:
            remediation = known.fix

        return FindingReport(
            title        = title,
            severity     = str(definition.get('severity') or 'info').lower(),
            affected_url = strip_query(first_url) if first_url else None,
            signature_pk = entry.get('pk'),
            description  = description,
            remediation  = remediation,
            cwe_id       = metadata.get('cwe_id'),
            evidence     = evidence,
            confidence   = (matches[0].get('confidence') if matches else None) or metadata.get('confidence'),

            affected_parameter = parameter_of(matches),
        )
