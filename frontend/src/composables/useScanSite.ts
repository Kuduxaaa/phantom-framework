/**
 * The site a scan found, for the tree and the map: its pages, the ideas
 * about each, and the place the last request went to.
 */

import { computed } from 'vue'
import type { Hypothesis, ScanResearch } from '@/api/researchTypes'
import type { ScanTraffic, SitePage } from '@/api/trafficTypes'
import { isNamed, nearest, siteTree, type SiteNode } from '@/utils/scanSite'

export function useScanSite(traffic: () => ScanTraffic, research: () => ScanResearch | null, live: () => boolean) {
  const pages = computed<SitePage[]>(() => traffic().pages.filter((page) => isNamed(page.url)))
  const tree = computed<SiteNode[]>(() => siteTree(pages.value))

  const places = computed<Set<string>>(() => {
    const found = new Set<string>()
    const walk = (nodes: SiteNode[]): void => nodes.forEach((node) => (found.add(node.key), walk(node.children)))

    walk(tree.value)

    return found
  })

  const at = computed<string | null>(() => {
    const last = traffic().requests[traffic().requests.length - 1]

    return live() && last ? nearest(last.url, places.value) : null
  })

  const ideas = computed<Map<string, Hypothesis[]>>(() => {
    const found = new Map<string, Hypothesis[]>()

    for (const item of research()?.hypotheses ?? []) {
      const key = item.url && nearest(item.url, places.value)

      if (key) {
        found.set(key, [...(found.get(key) ?? []), item])
      }
    }

    return found
  })

  return { pages, tree, places, ideas, at }
}
