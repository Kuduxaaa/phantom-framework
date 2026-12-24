/**
 * The site a scan is finding: its pages as a tree of folders, the same
 * tree as a map with the ideas of the research hanging from the page they
 * are about, and the pace of the requests.
 */

import type { Hypothesis } from '@/api/researchTypes'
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

export type MapTone = 'site' | 'folder' | 'page' | 'input' | 'idea' | 'testing' | 'confirmed' | 'settled'

export interface MapPoint {
  key:    string
  parent: string | null
  label:  string
  radius: number
  match:  boolean
  tone:   MapTone
  x?:     number
  y?:     number
}

export interface SiteMap {
  points:     MapPoint[]
  lines:      { source: string; target: string }[]
  neighbours: Map<string, Set<string>>
}

export const KEPT_REQUESTS = 600

const MAP_LIMIT = 260

function readable(segment: string): string {
  try {
    return decodeURIComponent(segment)
  } catch {
    return segment
  }
}

/**
 * The place of an address in the tree, from the host down. A trailing
 * slash makes no difference, and neither do http and https.
 */
export function placeOf(url: string): string[] {
  const [, host = '', path = ''] = /^[a-z]+:\/\/([^/?#]*)([^?#]*)/i.exec(url) ?? []

  return host ? [host.toLowerCase(), ...path.split('/').filter(Boolean)] : []
}

export const keyOf = (place: string[]): string => place.join('/')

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

function ideaTone(item: Hypothesis): MapTone {
  if (item.state === 'confirmed') {
    return 'confirmed'
  }

  if (item.state === 'testing' || item.state === 'checking') {
    return 'testing'
  }

  return item.state === 'open' || item.state === 'needs_input' ? 'idea' : 'settled'
}

/**
 * The tree as points and lines, nearest to the host first when there are
 * more than fit.
 */
export function siteMap(roots: SiteNode[], ideas: Hypothesis[]): SiteMap {
  const points: MapPoint[] = []
  const queue = roots.map((node) => ({ node, parent: null as string | null }))

  while (queue.length && points.length < MAP_LIMIT) {
    const { node, parent } = queue.shift()!
    const inputs = node.page?.params.length ?? 0
    const tone: MapTone = parent === null ? 'site' : node.children.length ? 'folder' : inputs ? 'input' : 'page'

    points.push({ key: node.key, parent, label: node.name, radius: tone === 'site' ? 10 : tone === 'folder' ? 6 : 4 + Math.min(2, inputs / 2), match: false, tone })
    queue.push(...node.children.map((child) => ({ node: child, parent: node.key })))
  }

  const known = new Set(points.map((point) => point.key))

  for (const item of ideas) {
    const parent = (item.url && nearest(item.url, known)) || roots[0]?.key

    if (parent && known.has(parent)) {
      points.push({ key: `idea:${item.id}`, parent, label: item.statement, radius: 6, match: false, tone: ideaTone(item) })
    }
  }

  const lines = points.filter((point) => point.parent !== null).map((point) => ({ source: point.parent!, target: point.key }))
  const neighbours = new Map<string, Set<string>>(points.map((point) => [point.key, new Set<string>()]))

  for (const { source, target } of lines) {
    neighbours.get(source)?.add(target)
    neighbours.get(target)?.add(source)
  }

  return { points, lines, neighbours }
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
