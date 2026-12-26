/**
 * Assets by the site they belong to: an address and everything found on
 * it read as one place, with the host first, then its services, software
 * and endpoints.
 */

import type { AssetSummary, AssetType } from '@/api/assetTypes'

type Located = Pick<AssetSummary, 'value' | 'type' | 'host'>

export interface AssetGroup<T> {
  key:    string
  assets: T[]
}

const ORIGIN = /^((?:[A-Z]+ )?)[a-z][a-z0-9+.-]*:\/\/([^/?#\s]+)(.+)$/

const SERVICE = /^(\S+:\d+)\/\S+$/

const FIRST: AssetType[] = ['domain', 'subdomain', 'ip', 'service', 'technology', 'certificate']

/**
 * The part that tells assets apart: the method and path of a URL (its
 * host is named beside it), anything else as it is.
 */
export function shortValue(asset: Located): string {
  const match = ORIGIN.exec(asset.value)

  return match ? `${match[1]}${match[3]}` : asset.value
}

/**
 * The host an asset is on, with its port when that is known.
 */
export function hostOf(asset: Located): string {
  return ORIGIN.exec(asset.value)?.[2] ?? (asset.type === 'service' ? SERVICE.exec(asset.value)?.[1] : undefined) ?? asset.host ?? ''
}

function rank(asset: Located): number {
  const place = FIRST.indexOf(asset.type)

  return place < 0 ? FIRST.length : place
}

/**
 * Sites in the order their first asset comes in; what belongs to no
 * single host is last, under an empty key.
 */
export function groupAssets<T extends Located>(assets: T[]): AssetGroup<T>[] {
  const groups = new Map<string, T[]>()

  for (const asset of assets) {
    const key = hostOf(asset) || (['domain', 'subdomain', 'ip'].includes(asset.type) ? asset.value : '')

    groups.set(key, [...(groups.get(key) ?? []), asset])
  }

  return [...groups]
    .map(([key, items]) => ({ key, assets: items.sort((a, b) => rank(a) - rank(b)) }))
    .sort((a, b) => Number(!a.key) - Number(!b.key))
}
