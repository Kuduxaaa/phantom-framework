/**
 * Recognise and mask credentials before they are shown on screen.
 *
 * One service for every human-facing view (history, inspector, repeater,
 * intercept, comparer, findings, logs): sensitive headers, cookie values,
 * URL parameters, JSON fields and well-known token formats are replaced
 * with a short, typed placeholder so a screenshot or screen share does not
 * leak a live credential.
 *
 * Masking is presentation only. It never touches captured bytes, and
 * comparisons run on the original text; only the rendered result is
 * masked. Spans are reported with their offsets so callers can mask text
 * that is also highlighted or diffed.
 */

import { formFields } from './httpFormat'
import { inlineSpans } from './inlineSecrets'

export interface SecretSpan {
  start: number
  end:   number
  kind:  string
}

export type SecretFinder = (text: string) => SecretSpan[]

const SENSITIVE_HEADER = /^(authorization|proxy-authorization|cookie|set-cookie)$|(token|secret|session|password|passwd|api[-_]?key|auth|credential|signature)/i

// Matched against the canonical form of a name (see `canonicalName`): a
// lower-case, `_`-delimited spelling, so `accessToken`, `access-token`
// and `AccessToken` all read as `access_token`. The strongly sensitive
// words are matched wherever they sit as a whole `_`-delimited word, so a
// prefix or suffix (`userPassword`, `x_access_token`) does not hide them;
// the broad, often-innocent words (`key`, `code`, `session`) match only
// as the whole name, so `zip_code` or `primaryKey` is not masked for no
// reason. Kept in step with `is_sensitive_name` in the backend.
const SENSITIVE_NAME =
  /(?:^|_)(?:password|passwd|secret|token|auth|authorization|jwt|bearer|otp|signature|credential|credentials|csrf|xsrf|apikey|access_token|refresh_token|id_token|auth_token|client_secret|api_key|private_key|session_id|session_token|csrf_token|xsrf_token)(?:_|$)|^(?:key|code|pass|pwd|sid|sig|session|sessionid)$/

const SCHEME = /^(Bearer|Basic|Digest|Token|Negotiate|NTLM|AWS4-HMAC-SHA256)\s+/i

const FORMATS: { kind: string; pattern: RegExp }[] = [
  { kind: 'private key', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { kind: 'JWT',         pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  { kind: 'AWS key',     pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { kind: 'GitHub token', pattern: /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g },
  { kind: 'GitHub token', pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { kind: 'GitLab token', pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'Slack token', pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g },
  { kind: 'Stripe key',  pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { kind: 'Google key',  pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: 'OpenAI key',  pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
]

const QUERY_PARAM = /([?&;])([^=&#\s]+)=([^&#\s]*)/g
const JSON_FIELD = /"([^"\\]{1,64})"(\s*:\s*)"((?:\\.|[^"\\])*)"/g
// A numeric value under a key, so a numeric secret is masked on the
// text-scan path as the parsed walker already masks it. Booleans and null
// are left. Kept in step with JSON_NUMBER in the backend.
const JSON_NUMBER = /"([^"\\]{1,64})"(\s*:\s*)(-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/g
const FORM_FIELD = /(^|[&\s])([A-Za-z0-9_.\-[\]]{1,64})=((?:[^&\s]*[^&;\s])?)/g

/**
 * Whether a header name carries credentials. The cross-origin policy
 * headers do not: `Access-Control-Allow-Credentials` says true or false.
 */
export function isSensitiveHeader(name: string): boolean {
  return !/^access-control-/i.test(name.trim()) && SENSITIVE_HEADER.test(name.trim())
}

/**
 * The canonical spelling of a parameter or field name: lower case, with
 * every word break written as a single `_`, so the case style a name
 * happens to use does not change whether it reads as sensitive.
 * `accessToken`, `access-token`, `AccessToken` and `access_token` all
 * canonicalise to `access_token`. Kept in step with `canonical_name` in
 * the backend.
 */
function canonicalName(name: string): string {
  return name
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z])([A-Z][a-z])/g, '$1_$2')
    .replace(/[\s\-.]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase()
}

/**
 * Whether a parameter or JSON field name carries credentials. Matched in
 * the canonical spelling, so a credential word is seen whatever case
 * style or affix the name uses (`accessToken`, `userPassword`), not only
 * the bare `access_token` form.
 */
export function isSensitiveName(name: string): boolean {
  return SENSITIVE_NAME.test(canonicalName(name))
}

/**
 * The placeholder shown instead of a secret: its kind and length, so the
 * user still knows what was there.
 */
export function placeholder(secret: string, kind = 'secret'): string {
  return `•••••••• (${kind}, ${secret.length.toLocaleString()} chars)`
}

/**
 * Mask a header value, keeping the auth scheme visible.
 */
export function maskValue(value: string): string {
  const trimmed = value.trim()
  const scheme = trimmed.match(SCHEME)?.[0] ?? ''
  const secret = trimmed.slice(scheme.length)

  return `${scheme}${placeholder(secret, scheme ? scheme.trim() : 'secret')}`
}

/**
 * Split a raw header line into name and value; null when the line is not
 * a header.
 */
export function splitHeader(line: string): { name: string; value: string } | null {
  const match = line.match(/^([!#$%&'*+\-.^_`|~0-9A-Za-z]+):\s?(.*)$/)

  return match ? { name: match[1]!, value: match[2]! } : null
}

function push(spans: SecretSpan[], start: number, end: number, kind: string): void {
  if (end > start) {
    spans.push({ start, end, kind })
  }
}

/**
 * Collect the body of each `multipart/form-data` part whose field name is
 * sensitive. A part's value sits on its own lines after the part headers,
 * where the name=value and JSON scanners never see it, so a password or a
 * client secret posted as form-data would otherwise go out in the clear.
 * The boundary is read from the body's own first delimiter line. Kept in
 * step with `multipart_spans` in the backend.
 */
function multipartSpans(text: string, spans: SecretSpan[]): void {
  const newline = text.indexOf('\n')

  if (newline <= 0) {
    return
  }

  const first = text.slice(0, newline).replace(/\s+$/, '')

  if (first.length < 3 || !first.startsWith('--')) {
    return
  }

  const boundary = first.slice(2).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const opening = new RegExp('(?:^|\\r?\\n)--' + boundary + '[ \\t]*\\r?\\n', 'g')
  const following = new RegExp('\\r?\\n--' + boundary)
  const blank = /\r?\n\r?\n/
  const disposition = /content-disposition\b[^\r\n]*/i
  const field = /;[ \t]*name[ \t]*=[ \t]*(?:"([^"\r\n]*)"|([^";\r\n]+))/i

  for (const mark of text.matchAll(opening)) {
    const head = (mark.index ?? 0) + mark[0].length
    const rest = text.slice(head)
    const split = blank.exec(rest)

    if (!split) {
      continue
    }

    const stop = following.exec(rest)

    if (stop && stop.index < split.index) {
      continue
    }

    const cd = disposition.exec(text.slice(head, head + split.index))

    if (!cd) {
      continue
    }

    const parameter = field.exec(cd[0])

    if (!parameter) {
      continue
    }

    const raw = parameter[1] !== undefined ? parameter[1] : parameter[2]!

    if (!isSensitiveName(decodeSafe(raw.trim()))) {
      continue
    }

    const bodyStart = head + split.index + split[0].length
    const term = following.exec(text.slice(bodyStart))
    const bodyEnd = term ? bodyStart + term.index : text.length

    push(spans, bodyStart, bodyEnd, 'field')
  }
}

/**
 * Find credential spans in a block of text: header values, cookie values
 * (both also where a header is quoted inside a line, `./inlineSecrets`),
 * query and form parameters, JSON string fields and known token formats.
 * Overlapping spans are merged.
 */
export function findSecrets(text: string): SecretSpan[] {
  const spans: SecretSpan[] = []

  let offset = 0

  for (const rawLine of text.split('\n')) {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
    const header = splitHeader(line)

    if (header && isSensitiveHeader(header.name)) {
      const valueStart = offset + line.length - header.value.length
      const lower = header.name.toLowerCase()

      if (lower === 'cookie' || lower === 'set-cookie') {
        const pairs = lower === 'cookie' ? header.value.split(';') : [header.value.split(';')[0] ?? '']

        let cursor = valueStart

        for (const pair of pairs) {
          const at = text.indexOf(pair, cursor)
          const eq = pair.indexOf('=')

          if (at >= 0 && eq >= 0) {
            push(spans, at + eq + 1, at + pair.length, 'cookie')
          }

          cursor = at >= 0 ? at + pair.length : cursor
        }
      } else {
        const scheme = header.value.match(SCHEME)?.[0] ?? ''

        push(spans, valueStart + scheme.length, valueStart + header.value.length, scheme ? scheme.trim() : 'header')
      }
    }

    offset += rawLine.length + 1
  }

  for (const { start, end, kind } of inlineSpans(text)) {
    push(spans, start, end, kind)
  }

  for (const match of text.matchAll(QUERY_PARAM)) {
    if (isSensitiveName(decodeSafe(match[2]!))) {
      const start = (match.index ?? 0) + match[1]!.length + match[2]!.length + 1

      push(spans, start, start + match[3]!.length, 'parameter')
    }
  }

  for (const match of text.matchAll(FORM_FIELD)) {
    if (isSensitiveName(decodeSafe(match[2]!))) {
      const start = (match.index ?? 0) + match[1]!.length + match[2]!.length + 1

      push(spans, start, start + match[3]!.length, 'parameter')
    }
  }

  for (const match of text.matchAll(JSON_FIELD)) {
    if (isSensitiveName(match[1]!)) {
      const start = (match.index ?? 0) + match[1]!.length + 2 + match[2]!.length + 1

      push(spans, start, start + match[3]!.length, 'field')
    }
  }

  for (const match of text.matchAll(JSON_NUMBER)) {
    if (isSensitiveName(match[1]!)) {
      const start = (match.index ?? 0) + match[1]!.length + 2 + match[2]!.length

      push(spans, start, start + match[3]!.length, 'field')
    }
  }

  multipartSpans(text, spans)

  for (const { kind, pattern } of FORMATS) {
    for (const match of text.matchAll(pattern)) {
      push(spans, match.index ?? 0, (match.index ?? 0) + match[0].length, kind)
    }
  }

  return mergeSpans(spans)
}

/**
 * Credential spans in the Pretty text of a form body. Its `name = value`
 * lines are decoded, so they are found from the fields themselves: a value
 * may hold a line break.
 */
export function findFormSecrets(body: string): SecretSpan[] {
  const spans: SecretSpan[] = []

  let offset = 0

  for (const { name, value } of formFields(body)) {
    const start = offset + name.length + 3

    if (isSensitiveName(name)) {
      push(spans, start, start + value.length, 'parameter')
    }

    offset = start + value.length + 1
  }

  return spans
}

function decodeSafe(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '))
  } catch {
    return value
  }
}

export function mergeSpans(spans: SecretSpan[]): SecretSpan[] {
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end)
  const merged: SecretSpan[] = []

  for (const span of sorted) {
    const last = merged[merged.length - 1]

    if (last && span.start <= last.end) {
      last.end = Math.max(last.end, span.end)
    } else {
      merged.push({ ...span })
    }
  }

  return merged
}

/**
 * Replace every secret in a text with its placeholder. `find` replaces
 * how they are found.
 */
export function maskText(text: string, find: SecretFinder = findSecrets): string {
  const spans = find(text)

  if (!spans.length) {
    return text
  }

  let out = ''
  let last = 0

  for (const span of spans) {
    out += text.slice(last, span.start) + placeholder(text.slice(span.start, span.end), span.kind)
    last = span.end
  }

  return out + text.slice(last)
}

/**
 * Mask secrets inside a URL (query parameters and token formats only).
 */
export function maskUrl(url: string): string {
  return maskText(url)
}

export { maskPieces, type TextPiece } from './secretPieces'
