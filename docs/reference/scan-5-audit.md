# Scan #5 coverage audit

## Confirmed causes

Scan #5 ran on December 26, 2026, at `http://localhost` for 17 seconds. The saved configuration selected Crawler and Signature, depth 3, a 100-address limit, browser discovery with a 15-page limit, API metadata discovery, redirects enabled, and HTTP history enabled. It supplied a Cookie header and used no saved account.

The captured browser and scanner exchanges both show `/` redirecting to `/portal.php`, followed by `/portal.php` redirecting to `/login.php`. The saved cookie was present on these requests. The retained `/login.php` body is the login form and the retained `/user_new.php` body is the public registration form. Both submit using POST. Public training and information pages and a JavaScript resource also answered. The protected application never appeared in the crawler’s successful responses.

Older history shows why that saved cookie was stale. On December 25, the exact Cookie header used in scan #5 received a 200 from `/portal.php` at 20:49:58 UTC (flow 2944). The same browser traffic then visited `/reset.php` at 20:50:01 (flow 2966) and `/logout.php` at 20:50:02 (flow 2968), where the server redirected to the login page. At 20:50:03 the same Cookie header received a login redirect from `/portal.php` (flow 2972). The sequence falls within scan #2’s browser-discovery interval. The browser flows carry no scan ID, so actor attribution relies on those timestamps. The record establishes that scan #5 reused a cookie that was already signed out before the scan began.

The crawler counts HTML and browser forms as observations. Its `parameters` and `endpoints` fields come from a different contract that admits URL query inputs and GET form fields. The retained successful HTML exposes POST controls, and the crawl recorded zero query or GET-form inputs and zero API descriptions. The seven reported forms are observations and can include repeats between browser and HTTP discovery.

The signature stage selected 27 checks, logged one callback-dependent skip, and returned zero matches and zero reported signature errors. The access-control stage skipped because there were no accounts. The runner treated returning stage summaries as lifecycle completion, and the reporting layer treated that completion as a clean result even with zero discovered endpoints.

## Historical request baseline

| Measure | Scan #5 |
| --- | ---: |
| Duration | 17 s |
| Crawler addresses attempted / reported read | 10 / 7 |
| Browser pages opened / addresses observed | 5 / 6 |
| Form observations / recognized parameters / crawler endpoint entries | 7 / 0 / 0 |
| Recorded scanner exchanges | 2,723 |
| Distinct method and exact URL pairs | 1,437 |
| Exchanges beyond the first for each pair | 1,286 |
| HTTP 200 / 301 / 302 / 403 / 404 | 637 / 1 / 1,293 / 2 / 790 |
| Redirects to `/login.php` | 632 |
| Signature stage exchanges by recorded stage boundary | 2,700 |
| Findings | 0 |

The repeat count groups by method and exact URL, including the query string. Requests in the same group can differ in headers or body. Stage attribution uses the timestamp of the saved `Stage: Signatures` activity entry and history timestamps, which have coarser precision. The separate browser/proxy captures are outside the 2,723 `SCAN` rows. The high request count mostly represents signature-stage requests and redirects after discovery had ended. It is not a measure of authenticated pages or input coverage.

To reproduce the historical counts, use a read-only connection to the original local SQLite database. Read `scans.id = 5`, including its configuration, summary and log. Filter `proxy_flows` to source `SCAN` and IDs 11240 through 13962. The row count equals `recorded_requests` and the saved request tail links into that range by flow ID. Group by `status_code` for status counts and by `(method, scheme, host, port, path, query)` for the repeat count. The retained responses can be inspected via `proxy_flows.response_sha = flow_blobs.sha256`. Keep raw headers, cookie values and bodies local.

The updated reporting returned **Insufficient coverage** when applied to the original summary. A read-only replay through `RequestCoverage.observe` and `RequestCoverage.observe_crawler_response` reproduced the exact HTTP status totals and 1,286 repeated method and URL pairs. It found one distinct crawler address that redirected to an observed password form, and the resulting report returned **Authentication required**. The replay sent zero requests and measured no change in detection performance.

## Stage contracts and gaps

| Component | Contract and observed gap |
| --- | --- |
| HTTP transport | The scoped client checks each redirect hop and records each exchange. A final HTTP 200 can be a login page reached through redirects. Browser captures and authorization replay have separate recorders. |
| Session management | A Cookie header establishes that a credential was sent. It cannot verify authenticated access. The saved run does not contain a successful session check. |
| Crawler and discovery | The HTTP parser and browser contribute form observations. The crawler reports these independently of concrete GET input entries. The historical traffic map mixes intermediate redirects, successful pages and some signature responses. |
| Signature registry and lifecycle | An active registry entry may be removed at preparation, skipped at execution, fail, or complete. The historical selection, skip and error totals do not establish requests or coverage per input. |
| Evidence storage | HTTP history retains individual exchanges and links bodies by content digest. The compact scan summary retains only a request tail. Full-run status and repetition counts require separate aggregation. |
| Finding deduplication | The runner keeps scan observations and confirmed finding IDs separately from new findings. Zero new findings can include existing findings. |
| Reporting | The scheduler status describes worker execution. A finding comparison needs coverage information before it can interpret a missing observation. |

## Signature inventory from the retained registry

The local registry contains 27 enabled entries. This inventory uses registry IDs and categories. The scan saved no per-check validation results. Category labels indicate intent and provide no measurements of precision, recall, or support for any individual application.

| Category | Registry IDs | Coverage constraint |
| --- | --- | --- |
| Exposure (2) | `credentials-disclosure`, `errors-and-vulns` | Depends on access to relevant content and its treatment by the matcher. |
| File inclusion (2) | `lfi-unix`, `lfi-windows` | OS-specific coverage and reachable input required. |
| Parameter fuzzing (6) | `fuzz-param-crlf`, `fuzz-param-rce`, `fuzz-param-sqli`, `fuzz-param-ssrf`, `fuzz-param-ssti`, `fuzz-param-xss` | Depends on available input points and a distinguishable response. Scan #5 provided no crawler endpoint entries. |
| Injection (11) | `crlf-injection`, `os-command-injection`, `sqli-error-based`, `ssti-detection`, `time-based-sqli`, `xss-js-context`, `xss-polyglot`, `xss-reflected`, `xss-reflected-executable`, `xss-via-header`, `xxe-injection` | Individual entries cover particular input and response contexts. |
| Misconfiguration (2) | `403-bypass-header`, `403-bypass-path` | Coverage depends on reachable resources and comparable responses. |
| Redirect (2) | `host-header-injection`, `open-redirect` | Depends on an observable redirect or response associated with the relevant application input. |
| SSRF (2) | `blind-ssrf-oob`, `ssrf-detection` | Blind check requires a callback address. This prerequisite was missing in scan #5. |

The 27-entry registry contains no dedicated access-control or application business-logic checks. The skipped account-based stage is a separate source of missing coverage. The historical run supports no precision, recall, false-positive or false-negative estimate. The other named applications have no measured baseline in this audit.

## Regression and measurement backlog

1. Use the isolated coverage fixture in `backend/tests/test_scan_result_integrity.py` as the reporting regression baseline. Run it from `backend/` with `python -m pytest -q tests/test_scan_result_integrity.py tests/test_scan_compare.py`. It verifies the sign-in redirect result, POST field accounting, URL fragment deduplication, status and repeat counts, and the comparison guard for incomplete runs.
2. Add route and form ground truth to passive discovery fixtures, with separate anonymous and authenticated expectations. Record configured limits, successful GET responses and recognized input counts for each run.
3. Preserve stage and source attribution for browser navigation and remote captures, and carry enough metadata to tell credentialed requests from intentional anonymous session controls. The historical browser source and compact request tail limited attribution in this audit.
4. Track measured discovery coverage per application and fixture revision. Compare repeat counts using the same method and URL definition and keep timing measurements separate from deterministic count assertions.
