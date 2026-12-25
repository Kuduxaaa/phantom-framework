/**
 * Language detection and pretty formatting of HTTP message bodies (JSON,
 * HTML/XML markup, form data). Formatting never changes the stored bytes.
 */

import type { BodyLanguage } from './syntaxTokens'

/**
 * Pick a body language from the media type, falling back to sniffing the
 * first non-blank character.
 */
export function detectLanguage(mime: string | null | undefined, text: string): BodyLanguage {
  const type = (mime ?? '').toLowerCase()

  if (type.includes('json')) return 'json'
  if (type.includes('html') || type.includes('xml') || type.includes('svg')) return 'markup'
  if (type.includes('x-www-form-urlencoded')) return 'form'
  if (type.includes('javascript') || type.includes('ecmascript')) return 'javascript'
  if (type.includes('css')) return 'css'

  const first = text.trimStart()[0]

  if (first === '{' || first === '[') return 'json'
  if (first === '<') return 'markup'

  return 'text'
}

/**
 * Indent JSON for the Pretty view; returns null when the text is not JSON.
 */
export function prettyJson(text: string): string | null {
  try {
    return JSON.stringify(JSON.parse(text), null, 2)
  } catch {
    return null
  }
}

/**
 * Put each tag of a compact HTML/XML document on its own indented line.
 * Text content and attribute values are kept byte for byte.
 */
export function prettyMarkup(text: string): string {
  const parts = text.replace(/>\s+</g, '><').split(/(?=<)|(?<=>)/)
  const lines: string[] = []

  let depth = 0

  for (const part of parts) {
    const piece = part.trim()

    if (!piece) {
      continue
    }

    const closing = /^<\//.test(piece)
    const opening = /^<[^!?/][^>]*[^/]?>$/.test(piece) && !/^<(br|hr|img|input|meta|link|area|base|col|embed|source|track|wbr)\b/i.test(piece)

    if (closing) {
      depth = Math.max(0, depth - 1)
    }

    lines.push(`${'  '.repeat(depth)}${piece}`)

    if (opening && !piece.endsWith('/>')) {
      depth += 1
    }
  }

  return lines.join('\n')
}

/**
 * The decoded fields of `a=1&b=two`, in order.
 */
export function formFields(text: string): { name: string; value: string }[] {
  return text
    .split('&')
    .map((pair) => {
      const at = pair.indexOf('=')
      const name = at < 0 ? pair : pair.slice(0, at)
      const value = at < 0 ? '' : pair.slice(at + 1)
      const decode = (part: string): string => {
        try {
          return decodeURIComponent(part.replace(/\+/g, ' '))
        } catch {
          return part
        }
      }

      return { name: decode(name), value: decode(value) }
    })
}

/**
 * Decode `a=1&b=two` into one `name = value` line per field.
 */
export function prettyForm(text: string): string {
  return formFields(text).map(({ name, value }) => `${name} = ${value}`).join('\n')
}
