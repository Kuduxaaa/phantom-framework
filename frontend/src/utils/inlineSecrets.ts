/**
 * Locate credential headers quoted in the middle of a line.
 *
 * A raw message starts every header on its own line; people and models
 * quote one inside a sentence, a list item or a command. Where such a
 * value ends, and whether it is a value at all, is less certain there, so
 * a credential is masked only when it looks like one: `Bearer
 * authentication` is prose, `Bearer 9f8e7d6c5b4a` is not.
 *
 * Mirrors `backend/app/core/redaction/inline.py` rule for rule. Each
 * stretch of text is read once, so the time stays linear on hostile input.
 */

export interface InlineSpan {
  start: number
  end:   number
  kind:  string
}

const INLINE_HEADER = /(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]{2,63})[*`]{0,3}:[*`]{0,3}([ \t\u00a0]*)["'`]?/g

/**
 * Matched against the lower-case name. Narrower than the names of whole
 * header lines: `auth-bypass: CVE-2026-1` and `Author: Jane` are ordinary
 * text.
 */
const INLINE_NAME =
  /^x-.*(?:token|secret|session|password|passwd|api[-_]?key|auth|credential|signature)|^(?:proxy-)?auth(?:orization)?$|(?:password|passwd|secret|token|api[-_]?key|credentials?|signature|session(?:[-_]?(?:id|key))?)$/

const KNOWN_SCHEME = /(Bearer|Basic|Digest|Token|Negotiate|NTLM|AWS4-HMAC-SHA256)[ \t\u00a0]+["'`]?/iy
const OTHER_SCHEME = /[A-Za-z-]{1,32}[ \t\u00a0]+["'`]?/y
const PARAMETERS =
  /[A-Za-z][A-Za-z0-9_-]{0,63}=(?:"[^"\n]*"|[^\s"'`<>•,]+)(?:,[ \t\u00a0]*[A-Za-z][A-Za-z0-9_-]{0,63}=(?:"[^"\n]*"|[^\s"'`<>•,]+))*/y
const WORD = /[^\s"'`<>•]+/y
const COOKIE_PAIR = /([!#$%&'*+\-.^_`|~0-9A-Za-z]{1,128}=)("[^"\n]*"|[^\s"'`<>•;]*)(;[ \t\u00a0]*)?/y
const PORT = /[0-9]{1,5}(?![A-Za-z0-9_~+=-])/y
const BARE_SCHEME =
  /(?<![A-Za-z0-9_-])(Bearer|Basic)([ \t\u00a0]+)([A-Za-z0-9._~+/-]{12,}=*)(?![A-Za-z0-9._~+/=-]|"[A-Za-z0-9])/gi

const OPAQUE = /[0-9=]|[A-Za-z0-9]{20}/
const MIXED_CASE = /[a-z][A-Z]/

/**
 * Words that hold a digit and are no secret: dates and times, a number with
 * its unit (`128-bit`), and the names of standards (`OAuth2`, `AES-256`).
 */
const ORDINARY =
  /^[([]?(?:[0-9]{4}[-/][0-9]{2}[-/][0-9]{2}(?:T[0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)?|[0-9]{1,2}[./][0-9]{1,2}[./][0-9]{4}|[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?|[0-9]{1,5}-?(?:bits?|bytes?|[km]b|chars?|characters?|digits?|letters?|words?|ms|sec|seconds?|min|minutes?|hours?|days?|weeks?|months?|years?|steps?|factors?|rounds?|times?)|OAuth-?[12](?:\.[0-9])?|SAML-?[12](?:\.[0-9])?|(?:AES|RSA|P)-?[0-9]{3,4}(?:-(?:GCM|CBC|CTR|ECB|CCM|OAEP|PSS))?|(?:HMAC-?)?SHA-?(?:[123]|224|256|384|512)(?:-(?:224|256|384|512))?|(?:HS|RS|ES|PS)(?:256|384|512)|(?:HMAC-?)?MD5|(?:Ed|X)25519|Argon2(?:id|i|d)?|PBKDF2|3DES|Base(?:32|64)(?:url)?|UTF-?8|(?:TLS|HTTP)[v/-]?[0-9](?:\.[0-9])?|RFC-?[0-9]{3,5}|CVE-[0-9]{4}-[0-9]{4,7})$/i

/**
 * The id of a detection rule, such as `sqli-error-2`. Ordinary only after
 * `signature:`; elsewhere the same shape can be a passphrase.
 */
const RULE_ID = /^[a-z]+(?:-[a-z]+)+-[0-9]{1,2}$/

const CLOSING = '.,;:)]}*'
const SHORTEST = 4

function matchAt(pattern: RegExp, text: string, at: number): RegExpExecArray | null {
  pattern.lastIndex = at

  return pattern.exec(text)
}

function withoutClosing(value: string): string {
  let end = value.length

  while (end > 0 && CLOSING.includes(value[end - 1]!)) {
    end -= 1
  }

  return value.slice(0, end)
}

/**
 * Whether a word reads as a credential and not as prose or source code: it
 * has a digit, an equals sign or a long unbroken run of letters, and is no
 * date, measure or standard. After an
 * authentication scheme, mixed case is enough. The length counts characters,
 * not UTF-16 units, as the backend does.
 */
function looksSecret(value: string, afterScheme = false): boolean {
  const longEnough = value.length >= SHORTEST * 2 || [...value].length >= SHORTEST

  return longEnough && !ORDINARY.test(value) && (OPAQUE.test(value) || (afterScheme && MIXED_CASE.test(value)))
}

/**
 * Collect the values of the cookies listed from a position on, only the
 * first one for `Set-Cookie`. Returns how far the text was read.
 */
function cookieSpans(text: string, start: number, single: boolean, spans: InlineSpan[]): number {
  let end = start
  let pair = matchAt(COOKIE_PAIR, text, end)

  while (pair) {
    const value = withoutClosing(pair[2]!)
    const valueStart = end + pair[1]!.length

    end += pair[0].length

    if (value) {
      spans.push({ start: valueStart, end: valueStart + value.length, kind: 'cookie' })
    }

    if (single || pair[3] === undefined) {
      break
    }

    pair = matchAt(COOKIE_PAIR, text, end)
  }

  return end
}

/**
 * Find the credential in a header value; an authorization header may name
 * a scheme of any kind. Returns how far the text was read as well.
 */
function valueSpan(text: string, start: number, authorization: boolean): { end: number; span: InlineSpan | null } {
  const known = matchAt(KNOWN_SCHEME, text, start)
  const scheme = known ?? (authorization ? matchAt(OTHER_SCHEME, text, start) : null)

  if (scheme) {
    const at = start + scheme[0].length
    const found = (matchAt(PARAMETERS, text, at) ?? matchAt(WORD, text, at))?.[0] ?? ''
    const value = withoutClosing(found)
    const end = at + found.length

    if (looksSecret(value, true)) {
      return { end, span: { start: at, end: at + value.length, kind: known ? known[1]! : 'header' } }
    }

    if (known) {
      return { end, span: null }
    }
  }

  const word = matchAt(WORD, text, start)?.[0] ?? ''
  const value = withoutClosing(word)

  return {
    end:  start + word.length,
    span: looksSecret(value) ? { start, end: start + value.length, kind: 'header' } : null,
  }
}

/**
 * Find the credentials of headers quoted anywhere in a text, and those
 * that follow a bare `Bearer` or `Basic`.
 */
export function inlineSpans(text: string): InlineSpan[] {
  const spans: InlineSpan[] = []

  let done = 0

  for (const header of text.matchAll(INLINE_HEADER)) {
    const name = header[1]!.toLowerCase()
    const start = (header.index ?? 0) + header[0].length

    if (start < done) {
      continue
    }

    if (name === 'cookie' || name === 'set-cookie') {
      done = cookieSpans(text, start, name === 'set-cookie', spans)

      continue
    }

    if (!INLINE_NAME.test(name) || (!header[2] && matchAt(PORT, text, start))) {
      continue
    }

    const { end, span } = valueSpan(text, start, name.endsWith('authorization'))

    done = end

    if (span && !(name === 'signature' && RULE_ID.test(text.slice(span.start, span.end)))) {
      spans.push(span)
    }
  }

  for (const bare of text.matchAll(BARE_SCHEME)) {
    const start = (bare.index ?? 0) + bare[1]!.length + bare[2]!.length
    const value = withoutClosing(bare[3]!)

    if (looksSecret(value, true)) {
      spans.push({ start, end: start + value.length, kind: bare[1]! })
    }
  }

  return spans
}
