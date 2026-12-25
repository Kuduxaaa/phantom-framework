/**
 * The HTTP version a raw request is sent with: the last word of its first
 * line, read and changed there, since the text is what goes out
 * (`docs/guides/repeater.md`).
 */

export type HttpVersion = 'HTTP/1.1' | 'HTTP/2'

const LINE = /^(\s*\S+ .*\S) (HTTP\/\d(?:\.\d)?)(\r?)$/

const CONNECTION_ONLY = /^(?:connection|keep-alive|proxy-connection|upgrade)\s*:/i

/**
 * Index of the request line: the first line with text.
 */
function lineIndex(lines: string[]): number {
  return lines.findIndex((line) => line.trim())
}

/**
 * The version written on the request line, or null when there is none.
 */
export function requestVersion(raw: string): string | null {
  const lines = raw.split('\n')

  return LINE.exec(lines[lineIndex(lines)] ?? '')?.[2] ?? null
}

/**
 * The request with another version. HTTP/2 has no per-connection headers
 * and servers refuse a request that carries one, so they go when it is
 * chosen; one typed afterwards stays.
 */
export function withVersion(raw: string, version: HttpVersion): string {
  const lines = raw.split('\n')
  const index = lineIndex(lines)
  const parts = LINE.exec(lines[index] ?? '')

  if (!parts) {
    return raw
  }

  const blank = lines.findIndex((line, at) => at > index && !line.trim())
  const end = blank < 0 ? lines.length : blank
  const headers = lines.slice(index + 1, end)

  return [
    ...lines.slice(0, index),
    `${parts[1]} ${version}${parts[3]}`,
    ...(version === 'HTTP/2' ? headers.filter((line) => !CONNECTION_ONLY.test(line)) : headers),
    ...lines.slice(end),
  ].join('\n')
}
