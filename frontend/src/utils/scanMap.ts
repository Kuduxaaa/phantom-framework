/**
 * The map of a scan as a path read from left to right: the site, the
 * pages that matter, the ideas about each page, and what testing them
 * gave. Only the vertical places are worked out here; the columns belong
 * to the component.
 */

import type { Hypothesis, HypothesisState, ResearchStep } from '@/api/researchTypes'
import type { Finding, Severity } from '@/types'
import { severityMix } from './findingGroups'
import { nearest, type SiteNode } from './scanSite'
import { plainRefs, shownState } from './scanResearch'

export type IdeaTone = 'idea' | 'testing' | 'confirmed' | 'settled'

export interface MapIdea {
  id:       number
  text:     string
  because:  string
  state:    HypothesisState | 'untested'
  tone:     IdeaTone
  requests: number
  short:    boolean
  page:     string
  y:        number
}

export interface MapPage {
  key:    string
  name:   string
  params: string[]
  ideas:  number
  found:  { count: number; worst: Severity } | null
  y:      number
}

export interface ScanMapLayout {
  sites:  { key: string; name: string; y: number }[]
  pages:  MapPage[]
  ideas:  MapIdea[]
  hidden: { keys: string[]; site: string; y: number } | null
  height: number
}

const PAGE_STEP = 42

const IDEA_STEP = 74

const SHORT_STEP = 42

const PAGES_WITHOUT_IDEAS = 6

const PAGES_ALONE = 14

export function ideaTone(state: HypothesisState | 'untested'): IdeaTone {
  if (state === 'confirmed') {
    return 'confirmed'
  }

  if (state === 'testing' || state === 'checking') {
    return 'testing'
  }

  return state === 'open' || state === 'needs_input' ? 'idea' : 'settled'
}

/**
 * Lay the map out. Pages with ideas come first, then a few of the others,
 * those that take parameters before the rest; what does not fit is
 * counted. An idea that led nowhere takes one line. An idea
 * about no known page belongs to the site itself. A page with findings
 * comes before the others without ideas and carries their number.
 */
export function scanMap(roots: SiteNode[], items: Hypothesis[], steps: ResearchStep[], live: boolean, findings: Pick<Finding, 'affected_url' | 'severity'>[] = []): ScanMapLayout {
  const layout: ScanMapLayout = { sites: [], pages: [], ideas: [], hidden: null, height: 0 }
  const nodes = new Map<string, { node: SiteNode; site: string }>()

  const walk = (node: SiteNode, site: string): void => {
    nodes.set(node.key, { node, site })
    node.children.forEach((child) => walk(child, site))
  }

  roots.forEach((root) => walk(root, root.key))

  if (!roots.length) {
    return layout
  }

  const about = new Map<string, Hypothesis[]>()

  for (const item of items) {
    const key = (item.url && nearest(item.url, nodes)) || roots[0]!.key

    about.set(key, [...(about.get(key) ?? []), item])
  }

  const found = new Map<string, Pick<Finding, 'severity'>[]>()

  for (const finding of findings) {
    const key = nearest(finding.affected_url, nodes)

    if (key) {
      found.set(key, [...(found.get(key) ?? []), finding])
    }
  }

  const foundOn = (key: string): MapPage['found'] => {
    const [worst] = severityMix(found.get(key) ?? [])

    return worst ? { count: found.get(key)!.length, worst: worst.severity } : null
  }

  const sent = new Map<number, number>()

  for (const step of steps) {
    if (step.hypothesis_id !== null && step.flow_id !== null) {
      sent.set(step.hypothesis_id, (sent.get(step.hypothesis_id) ?? 0) + 1)
    }
  }

  const place = (key: string, from: number): number => {
    const own = about.get(key) ?? []

    let next = from

    for (const item of own) {
      const state = shownState(item, live)
      const tone = ideaTone(state)
      const step = tone === 'settled' ? SHORT_STEP : IDEA_STEP

      layout.ideas.push({
        id: item.id, text: plainRefs(item.statement), because: plainRefs(item.because ?? ''), state, tone,
        requests: sent.get(item.id) ?? 0, short: tone === 'settled', page: key, y: next + step / 2,
      })
      next += step
    }

    return next - from
  }

  let y = 0

  for (const root of roots) {
    const top = y
    const own = [...nodes.values()].filter(({ node, site }) => site === root.key && node.key !== root.key && (node.page || about.has(node.key))).map(({ node }) => node)
    const rank = (node: SiteNode): number => (about.has(node.key) ? 0 : found.has(node.key) ? 1 : node.page?.params.length ? 2 : 3)
    const ordered = [0, 1, 2, 3].map((value) => own.filter((node) => rank(node) === value))
    const others = [...ordered[1]!, ...ordered[2]!, ...ordered[3]!]
    const kept = others.slice(0, items.length ? PAGES_WITHOUT_IDEAS : PAGES_ALONE)
    const rest = others.slice(kept.length)

    y += place(root.key, y)

    for (const node of [...ordered[0]!, ...kept]) {
      const height = Math.max(PAGE_STEP, place(node.key, y))

      layout.pages.push({
        key: node.key, name: `/${node.key.slice(root.key.length + 1)}`, params: node.page?.params ?? [],
        ideas: about.get(node.key)?.length ?? 0, found: foundOn(node.key), y: y + height / 2,
      })
      y += height
    }

    if (rest.length && !layout.hidden) {
      layout.hidden = { keys: rest.map((node) => node.key), site: root.key, y: y + PAGE_STEP / 2 }
      y += PAGE_STEP
    }

    y = Math.max(y, top + IDEA_STEP)
    layout.sites.push({ key: root.key, name: root.name, y: (top + y) / 2 })
  }

  layout.height = y

  return layout
}
