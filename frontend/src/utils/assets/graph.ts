/**
 * The asset graph as the canvas draws it (`useForceGraph`): one point
 * per node, sized by how many edges touch it, coloured by what it is
 * (hosts, services, endpoints, technologies, findings, targets), dimmed
 * when ignored, inactive or gone; edges only between nodes present;
 * neighbours for hover focus; a search marks matching labels without
 * hiding the rest. Pure functions.
 */

import type { AssetGraph, AssetGraphNode } from '@/api/assetTypes'
import type { ForceLine, ForcePoint, ForceView } from '@/composables/useForceGraph'

export interface AssetPoint extends ForcePoint {
  node:   AssetGraphNode
  degree: number
}

export type AssetGraphView = ForceView<AssetPoint>

const TYPE_COLOUR: Record<string, string> = {
  domain:         '--fg',
  subdomain:      '--fg',
  ip:             '--fg-muted',
  service:        '--sev-info',
  endpoint:       '--sev-low',
  parameter:      '--fg-subtle',
  api:            '--sev-medium',
  technology:     '--warn',
  certificate:    '--fg-faint',
  websocket:      '--sev-info',
  email:          '--fg-subtle',
  repository:     '--fg-subtle',
  cloud_resource: '--fg-muted',
}

/**
 * The theme token a node is drawn with.
 */
export function colourOfNode(node: AssetGraphNode): string {
  if (node.kind === 'finding') return '--accent'
  if (node.kind === 'target') return '--ok'

  return TYPE_COLOUR[node.type ?? ''] ?? '--fg-muted'
}

/**
 * The legend: what each colour means, for the types present.
 */
export function legendOf(graph: AssetGraph): { label: string; colour: string }[] {
  const seen = new Map<string, string>()

  for (const node of graph.nodes) {
    const label = node.kind === 'asset' ? (node.type ?? 'asset').replace('_', ' ') : node.kind

    if (!seen.has(label)) {
      seen.set(label, colourOfNode(node))
    }
  }

  return [...seen].map(([label, colour]) => ({ label, colour }))
}

export function buildAssetGraph(graph: AssetGraph, search: string): AssetGraphView {
  const needle = search.trim().toLowerCase()
  const keys = new Set(graph.nodes.map((node) => node.id))
  const lines: ForceLine<AssetPoint>[] = []
  const neighbours = new Map<string, Set<string>>()
  const degree = new Map<string, number>()

  for (const edge of graph.edges) {
    if (!keys.has(edge.source) || !keys.has(edge.target) || edge.source === edge.target) {
      continue
    }

    lines.push({ source: edge.source, target: edge.target })

    for (const [from, to] of [[edge.source, edge.target], [edge.target, edge.source]] as const) {
      neighbours.set(from, (neighbours.get(from) ?? new Set()).add(to))
      degree.set(from, (degree.get(from) ?? 0) + 1)
    }
  }

  const points = graph.nodes.map<AssetPoint>((node) => {
    const count = degree.get(node.id) ?? 0

    return {
      key:    node.id,
      label:  node.label,
      node,
      degree: count,
      radius: Math.min(16, (node.kind === 'asset' ? 4 : 5) + Math.sqrt(count) * 1.8),
      match:  needle !== '' && node.label.toLowerCase().includes(needle),
      exists: !node.missing && node.review !== 'ignored' && node.active !== false,
    }
  })

  return { points, lines, neighbours }
}

export interface EdgeLine {
  relation:   string
  direction:  'out' | 'in'
  peer:       string
  confidence: number
  sources:    string
  lastSeen:   string
}

/**
 * The relations of one node for its hover card: direction from the
 * node's side, the peer's label, confidence, which sources saw it and
 * when last; strongest first, at most `limit`.
 */
export function edgesOf(graph: AssetGraph, key: string, limit = 5): { lines: EdgeLine[]; more: number } {
  const labels = new Map(graph.nodes.map((node) => [node.id, node.label]))
  const touching = graph.edges.filter((edge) => edge.source === key || edge.target === key)
  const lines = touching
    .sort((a, b) => b.confidence - a.confidence || b.observation_count - a.observation_count)
    .slice(0, limit)
    .map<EdgeLine>((edge) => ({
      relation:   edge.relation.replace(/_/g, ' '),
      direction:  edge.source === key ? 'out' : 'in',
      peer:       labels.get(edge.source === key ? edge.target : edge.source) ?? '?',
      confidence: edge.confidence,
      sources:    Object.keys(edge.sources).map((name) => name.replace('_', ' ')).join(', ') || edge.origin,
      lastSeen:   edge.last_seen_at,
    }))

  return { lines, more: Math.max(0, touching.length - limit) }
}
