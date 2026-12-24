/**
 * The attack surface of a target: the endpoints of the asset inventory
 * that belong to its host, by the origin that serves them.
 */

import type { AssetSummary } from '@/api/assetTypes'

export interface SurfaceEndpoint {
  id:         number
  method:     string
  path:       string
  parameters: string[]
  seen:       number
  findings:   number
}

export interface SurfaceOrigin {
  origin:    string
  host:      string
  findings:  number
  endpoints: SurfaceEndpoint[]
}

/**
 * The host of a target identifier: of a URL, of `host:port`, or what a
 * wildcard ends with.
 */
export function targetHost(identifier: string): string {
  const bare = identifier.trim().replace(/^https?:\/\//i, '').split(/[/?#]/)[0]!.replace(/^\*\./, '')

  return (bare.startsWith('[') ? bare.slice(1, bare.indexOf(']')) : bare.replace(/:\d+$/, '')).toLowerCase()
}

/**
 * Whether a host is the target's own; a wildcard covers the hosts under it.
 */
export function onTarget(host: string | null, identifier: string): boolean {
  const own = targetHost(identifier)
  const seen = (host ?? '').toLowerCase()

  return seen === own || (identifier.includes('*') && seen.endsWith(`.${own}`))
}

const PORTS: Record<string, number> = { http: 80, https: 443 }

/**
 * Endpoints by origin. Origins with findings come first; endpoints are in
 * path order, so what belongs together stands together.
 */
export function surfaceOf(assets: AssetSummary[], identifier: string): SurfaceOrigin[] {
  const origins = new Map<string, SurfaceOrigin>()

  for (const asset of assets) {
    if (asset.type !== 'endpoint' || !onTarget(asset.host, identifier)) {
      continue
    }

    const { method, scheme, port, path, parameters } = asset.attributes as { method?: string; scheme?: string; port?: number; path?: string; parameters?: string[] }
    const host = asset.host ?? ''
    const origin = `${scheme ?? 'https'}://${host}${port && port !== PORTS[scheme ?? 'https'] ? `:${port}` : ''}`
    const entry = origins.get(origin) ?? { origin, host, findings: 0, endpoints: [] }

    entry.findings += asset.finding_count
    entry.endpoints.push({ id: asset.id, method: method ?? '', path: path ?? asset.value, parameters: parameters ?? [], seen: asset.observation_count, findings: asset.finding_count })
    origins.set(origin, entry)
  }

  for (const entry of origins.values()) {
    entry.endpoints.sort((a, b) => a.path.localeCompare(b.path, undefined, { numeric: true }) || a.method.localeCompare(b.method))
  }

  return [...origins.values()].sort((a, b) => b.findings - a.findings || a.origin.localeCompare(b.origin))
}
