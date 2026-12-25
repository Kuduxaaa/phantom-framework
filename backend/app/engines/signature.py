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

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.core.findings.weakness import weakness_of
from app.core.scanners.injection import expand_injection_paths
from app.core.scanners.signature_scanner import SignatureScanner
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
    produces = ('findings',)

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

        total = len(signatures)
        state = {'done': 0, 'matched': 0, 'errors': 0, 'skipped': 0}
        semaphore = asyncio.Semaphore(max(1, concurrency // 2))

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
                scanner = SignatureScanner(http_client=context.http, concurrency=concurrency, oob=context.inputs.get('oob'))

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

                if result.get('skipped'):
                    state['skipped'] += 1
                    await context.log(f'{definition.get("id")}: {result.get("error")}', 'warn')

                elif result.get('success') is False:
                    state['errors'] += 1
                    await context.log(f'{definition.get("id")}: {result.get("error")}', 'error')

                elif result.get('matched'):
                    state['matched'] += 1
                    places = by_place(result.get('results', []))

                    for matches in places[:MAX_PLACES]:
                        await context.report(self._finding(entry, matches))

                    if len(places) > MAX_PLACES:
                        await context.log(f'{definition.get("id")}: matched in {len(places)} places; the first {MAX_PLACES} are recorded', 'warn')

                await context.progress(self.name, state['done'], total)

        # Every signature is waited for, also when the scan is stopped: one
        # that has already matched still records what it found.
        ended = await asyncio.gather(*(execute(entry) for entry in signatures), return_exceptions=True)
        stopped = next((error for error in ended if isinstance(error, BaseException)), None)

        if stopped is not None:
            raise stopped

        return {
            'signatures': total,
            'matched':    state['matched'],
            'errors':     state['errors'],
            'skipped':    state['skipped'],
        }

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
                    'reflection':  match.get('reflection'),
                }
                for match in matches[:MAX_EVIDENCE_MATCHES]
            ],
            'total_matches': len(matches),
            'signature_id':  definition.get('id'),
        }

        if metadata.get('limitations'):
            evidence['limitations'] = str(metadata['limitations']).strip()[:2000]

        title = str(definition.get('name') or definition.get('id'))
        description = (definition.get('description') or '').strip() or None
        remediation = metadata.get('remediation')
        known = weakness_of(metadata.get('cwe_id'))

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
            confidence   = metadata.get('confidence'),

            affected_parameter = parameter_of(matches),
        )
