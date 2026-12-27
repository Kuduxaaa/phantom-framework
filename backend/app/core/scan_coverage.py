"""Coverage is derived from observations independently of worker lifecycle."""

from collections import Counter, defaultdict
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit


TERMINAL = frozenset({'completed', 'failed', 'cancelled'})
AUTH_RESPONSES = frozenset({401, 419, 440})
REDIRECTS = frozenset({301, 302, 303, 307, 308})
MAX_REQUEST_KEYS = 10_000


def page_address(url: str) -> tuple[str, str, str]:
    parts = urlsplit(url)
    return parts.scheme.lower(), parts.netloc.lower(), parts.path or '/'


class PasswordForm(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_form = False
        self.found = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == 'form':
            self.in_form = True
        elif self.in_form and tag == 'input' and (dict(attrs).get('type') or '').lower() == 'password':
            self.found = True

    def handle_endtag(self, tag: str) -> None:
        if tag == 'form':
            self.in_form = False


class RequestCoverage:
    """Aggregate observed exchanges independently of the retained request tail."""

    def __init__(self) -> None:
        self._statuses: dict[str, Counter[str]] = defaultdict(Counter)
        self._request_keys: set[tuple[str, str]] = set()
        self._repeated = 0
        self._repeat_limit = False
        self._auth_statuses = 0
        self._auth_parse_errors = 0
        self._password_pages: set[tuple[str, str, str]] = set()
        self._redirects: set[tuple[tuple[str, str, str], tuple[str, str, str]]] = set()

    def observe(self, stage: str, method: str, url: str, status: int | None) -> None:
        self._statuses[stage or 'setup'][str(status) if status else 'no_response'] += 1
        key = (method.upper(), url.partition('#')[0])
        if key in self._request_keys:
            self._repeated += 1
        elif len(self._request_keys) < MAX_REQUEST_KEYS:
            self._request_keys.add(key)
        else:
            self._repeat_limit = True

    def observe_crawler_response(self, url: str, status: int, mime: str, location: str, body: str) -> None:
        if status in AUTH_RESPONSES:
            self._auth_statuses += 1
        elif status in REDIRECTS and location:
            try:
                source, target = page_address(url), page_address(urljoin(url, location))
            except ValueError:
                return

            if source != target and source[:2] == target[:2] and len(self._redirects) < MAX_REQUEST_KEYS:
                self._redirects.add((source, target))
        elif 200 <= status < 300 and (not mime or 'html' in mime.lower()) and len(self._password_pages) < MAX_REQUEST_KEYS:
            # Avoid parsing the common case with no password field at all.
            if 'password' not in body.lower():
                return
            page = PasswordForm()
            try:
                page.feed(body)
            except (AssertionError, ValueError):
                self._auth_parse_errors += 1
                return
            if page.found:
                self._password_pages.add(page_address(url))

    def summary(self) -> dict:
        statuses: Counter[str] = Counter()
        for stage in self._statuses.values():
            statuses.update(stage)

        # A password form on a public landing page is insufficient by itself.
        gated = {source for source, target in self._redirects if target in self._password_pages}
        return {
            'observed_requests': sum(statuses.values()),
            'http_statuses': dict(statuses),
            'by_stage': {name: dict(counts) for name, counts in self._statuses.items()},
            'repeated_method_urls': self._repeated,
            'repeat_count_is_lower_bound': self._repeat_limit,
            'crawler_auth_responses': self._auth_statuses,
            'crawler_auth_parse_errors': self._auth_parse_errors,
            'crawler_redirects_to_password_pages': len(gated),
        }


def scan_coverage(status: str, config: dict, summary: dict, findings_count: int) -> dict | None:
    """Derive a result for both current and historical scan records."""
    if status not in TERMINAL:
        return None

    engines = config.get('engines') or []

    def section(name: str) -> dict:
        value = summary.get(name)
        return value if isinstance(value, dict) else {}

    crawler = section('crawler')
    signature = section('signature')
    preparation = section('signature_preparation')
    research = section('research')
    access = section('access')
    requests = section('request_metrics')
    auth: list[str] = []
    insufficient: list[str] = []
    partial: list[str] = []

    # A scan that ran with a session the crawler could confirm (it told the
    # site's signed-in answers from a stranger's) is working as asked: the
    # 401s it still met are addresses that account may not reach, not a sign
    # that the whole scan ran signed out. Only count them against coverage
    # when there was no session, or one that could not be confirmed.
    session_ok = bool(summary.get('authenticated')) and not crawler.get('session_unsure') and not summary.get('session_rejected')

    if summary.get('session_rejected'):
        auth.append('session_rejected')
    if summary.get('needs_sign_in') or (requests.get('crawler_auth_responses') and not session_ok):
        auth.append('authentication_response')
    if requests.get('crawler_redirects_to_password_pages'):
        auth.append('redirect_to_password_page')

    if 'crawler' in engines:
        if not crawler.get('pages_crawled'):
            insufficient.append('no_crawl_responses')
        if crawler.get('session_unsure'):
            insufficient.append('session_unverified')
        if 'signature' in engines and crawler.get('endpoints') == 0:
            insufficient.append('no_crawler_endpoints')
        if crawler.get('browser_unavailable'):
            partial.append('browser_unavailable')
        if crawler.get('address_limit_reached'):
            partial.append('crawler_address_limit')
        if crawler.get('form_inventory_truncated'):
            partial.append('form_inventory_limit')

    prepared = signature.get('signatures')
    prepared = prepared if isinstance(prepared, int) and prepared >= 0 else None
    skipped = signature.get('skipped')
    skipped = skipped if isinstance(skipped, int) and skipped >= 0 else 0
    failed = signature.get('errors')
    failed = failed if isinstance(failed, int) and failed >= 0 else 0
    if 'signature' in engines:
        if prepared is None or prepared <= skipped + failed:
            insufficient.append('no_successful_signature_checks')
        if skipped:
            partial.append('signature_checks_skipped')
        if failed:
            partial.append('signature_checks_failed')
        if preparation.get('invalid') or preparation.get('missing_collection'):
            partial.append('signature_preparation_skips')

    if 'research' in engines and research.get('status') != 'done':
        partial.append('research_incomplete')
    if summary.get('access_skipped'):
        partial.append('access_skipped')
    elif access.get('status') == 'stopped':
        partial.append('access_stopped')
    elif status == 'completed' and (config.get('access') or {}).get('enabled') and access.get('status') != 'ran':
        partial.append('access_not_reported')
    statuses = requests.get('http_statuses')
    if (isinstance(statuses, dict) and statuses.get('no_response')) or summary.get('tls_failures'):
        partial.append('transport_errors')
    if requests.get('crawler_auth_parse_errors'):
        partial.append('crawler_auth_parse_errors')
    if summary.get('lost_requests'):
        partial.append('history_write_error')

    if status == 'failed':
        outcome = 'authentication_required' if summary.get('session_rejected') else 'failed'
    elif status == 'cancelled':
        outcome = 'partially_completed'
        partial.append('cancelled')
    elif auth:
        outcome = 'authentication_required'
    elif insufficient:
        outcome = 'insufficient_coverage'
    elif partial:
        outcome = 'partially_completed'
    elif findings_count:
        outcome = 'completed_with_findings'
    elif 'signature' in engines or research.get('status') == 'done' or access.get('status') == 'ran':
        outcome = 'completed_no_findings'
    else:
        outcome = 'discovery_only'

    coverage = {'outcome': outcome, 'reasons': [*auth, *insufficient, *partial]}
    if prepared is not None:
        coverage['signature_checks'] = {
            'prepared': prepared, 'attempted': max(0, prepared - skipped),
            'succeeded': max(0, prepared - skipped - failed), 'failed': failed, 'skipped': skipped,
        }
    return coverage
