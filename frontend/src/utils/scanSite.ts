/**
 * The site a scan is finding: its pages as a tree of folders, without the
 * addresses that only probe how the server reads a path, and the pace of
 * the requests.
 */

import type { ScanTraffic, ScanTrafficEvent, SentRequest, SitePage } from '@/api/trafficTypes'

export interface SiteNode {
  key:      string
  name:     string
  page:     SitePage | null
  children: SiteNode[]
}

export interface SiteRow {
  node:  SiteNode
  level: number
}

export const KEPT_REQUESTS = 600

function readable(segment: string): string {
  try {
    return decodeURIComponent(segment)
  } catch {
    return segment
  }
}

/**
 * The place of an address in the tree, from the host down. A trailing
 * slash makes no difference, and neither do `.` segments, http and https.
 */
export function placeOf(url: string): string[] {
  const [, host = '', path = ''] = /^[a-z]+:\/\/([^/?#]*)([^?#]*)/i.exec(url) ?? []

  return host ? [host.toLowerCase(), ...path.split('/').filter((segment) => segment && segment !== '.')] : []
}

export const keyOf = (place: string[]): string => place.join('/')

const BARE_SUFFIX = /^\.(?:html?|php|aspx?|jsp|json|xml|txt)$/i

/**
 * Whether an address names something. Signatures also ask for paths like
 * `/%0a`, `/..;/` and `/.html` to see how the server reads them; an answer
 * to one is no page of the site.
 */
export function isNamed(url: string): boolean {
  return placeOf(url).slice(1).every((segment) => {
    const name = readable(segment)

    return /[\p{L}\p{N}]/u.test(name) && !/\p{Cc}/u.test(name) && !BARE_SUFFIX.test(name)
  })
}

/**
 * Pages as folders, folders first, by name.
 */
export function siteTree(pages: SitePage[]): SiteNode[] {
  const roots: SiteNode[] = []
  const known = new Map<string, SiteNode>()

  for (const page of pages) {
    const place = placeOf(page.url)
    let level = roots

    place.forEach((segment, depth) => {
      const key = keyOf(place.slice(0, depth + 1))
      let node = known.get(key)

      if (!node) {
        node = { key, name: readable(segment), page: null, children: [] }
        known.set(key, node)
        level.push(node)
      }

      if (depth === place.length - 1) {
        node.page ??= page
      }

      level = node.children
    })
  }

  const sort = (nodes: SiteNode[]): void => {
    nodes.sort((left, right) => Number(right.children.length > 0) - Number(left.children.length > 0) || left.name.localeCompare(right.name))
    nodes.forEach((node) => sort(node.children))
  }

  sort(roots)

  return roots
}

/**
 * The tree as the rows on screen, without what is inside closed folders.
 */
export function siteRows(nodes: SiteNode[], closed: Set<string>, level = 0): SiteRow[] {
  return nodes.flatMap((node) => [{ node, level }, ...(closed.has(node.key) ? [] : siteRows(node.children, closed, level + 1))])
}

/**
 * The deepest place in the tree an address belongs to, or null.
 */
export function nearest(url: string, known: { has: (key: string) => boolean }): string | null {
  const place = placeOf(url)

  while (place.length) {
    const key = keyOf(place)

    if (known.has(key)) {
      return key
    }

    place.pop()
  }

  return null
}

/**
 * What is known with what just arrived. Requests are told apart by their
 * number, so a snapshot and the events around it can overlap.
 */
export function mergeTraffic(before: ScanTraffic, news: ScanTraffic & Partial<Pick<ScanTrafficEvent, 'links'>>): ScanTraffic {
  const requests = new Map(before.requests.map((row) => [row.n, row]))
  const pages = new Map(before.pages.map((page) => [page.url, page]))

  for (const row of news.requests) {
    requests.set(row.n, { ...row, flow_id: row.flow_id ?? requests.get(row.n)?.flow_id ?? null })
  }

  for (const [n, flowId] of news.links ?? []) {
    const row = requests.get(n)

    if (row) {
      requests.set(n, { ...row, flow_id: flowId })
    }
  }

  for (const page of news.pages) {
    if ((pages.get(page.url)?.hits ?? 0) <= page.hits) {
      pages.set(page.url, page)
    }
  }

  return {
    sent:     Math.max(before.sent, news.sent),
    requests: [...requests.values()].sort((left, right) => left.n - right.n).slice(-KEPT_REQUESTS),
    pages:    [...pages.values()],
  }
}

/**
 * The requests to one place: what the history kept, then the ones the
 * scan still lists. The older ones are numbered below the rest, so the
 * order holds and no two share a number.
 */
export function withHistory(recorded: SentRequest[], kept: SentRequest[]): SentRequest[] {
  const listed = new Set(kept.map((row) => row.flow_id))
  const numbers = new Set(kept.map((row) => row.n))
  const older = recorded.filter((row) => row.flow_id === null ? !numbers.has(row.n) : !listed.has(row.flow_id))

  return [...older.map((row, index) => ({ ...row, n: index - older.length })), ...kept]
}

/**
 * Requests per second for each of the last `seconds` seconds, oldest first.
 */
export function pace(requests: SentRequest[], now: number, seconds = 40): number[] {
  const bars = Array.from({ length: seconds }, () => 0)

  for (let index = requests.length - 1; index >= 0; index -= 1) {
    const ago = Math.max(0, Math.floor(now - requests[index]!.ts))

    if (ago >= seconds) {
      break
    }

    bars[seconds - 1 - ago]! += 1
  }

  return bars
}

/**
 * The kind of a page by its ending, for its mark in the tree.
 */
export function pageKind(name: string): 'code' | 'script' | 'data' | 'page' {
  const ending = /\.([a-z0-9]+)$/i.exec(name)?.[1]?.toLowerCase() ?? ''

  if (['php', 'asp', 'aspx', 'jsp', 'cgi', 'py', 'rb', 'do'].includes(ending)) {
    return 'code'
  }

  if (['js', 'mjs', 'ts', 'map', 'css'].includes(ending)) {
    return 'script'
  }

  return ['json', 'xml', 'txt', 'yml', 'yaml', 'env', 'sql', 'log', 'bak', 'zip', 'conf', 'ini'].includes(ending) ? 'data' : 'page'
}

/**
 * How an answer reads at a glance.
 */
export function answerTone(status: number | null): 'ok' | 'moved' | 'refused' | 'failed' {
  if (status === null || status >= 500) {
    return 'failed'
  }

  return status < 300 ? 'ok' : status < 400 ? 'moved' : 'refused'
}

/**
 * The part of an address after the host.
 */
export function pathOf(url: string): string {
  return url.replace(/^[a-z]+:\/\/[^/?#]*/i, '') || '/'
}
