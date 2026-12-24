import { describe, expect, it } from 'vitest'
import type { AssetSummary } from '@/api/assetTypes'
import { onTarget, surfaceOf, targetHost } from '../targetSurface'

function endpoint(id: number, host: string, attributes: Record<string, unknown>, finding_count = 0): AssetSummary {
  return { id, type: 'endpoint', host, value: '', attributes, finding_count, observation_count: 1 } as unknown as AssetSummary
}

describe('target surface', () => {
  it('reads the host of every kind of identifier', () => {
    expect(['shop.test', 'https://Shop.test:8443/a?b', 'shop.test:81', '*.shop.test', 'http://[::1]:80/'].map(targetHost)).toEqual(['shop.test', 'shop.test', 'shop.test', 'shop.test', '::1'])
  })

  it('keeps to the target, and to hosts under a wildcard', () => {
    expect(onTarget('api.shop.test', 'shop.test')).toBe(false)
    expect(onTarget('api.shop.test', '*.shop.test')).toBe(true)
    expect(onTarget('evilshop.test', '*.shop.test')).toBe(false)
    expect(onTarget(null, 'shop.test')).toBe(false)
  })

  it('groups by origin, findings first, endpoints in path order', () => {
    const surface = surfaceOf([
      endpoint(1, 'shop.test', { method: 'GET', scheme: 'http', port: 80, path: '/b' }),
      endpoint(2, 'shop.test', { method: 'GET', scheme: 'https', port: 8443, path: '/orders/10' }, 1),
      endpoint(3, 'shop.test', { method: 'GET', scheme: 'https', port: 8443, path: '/orders/9', parameters: ['v'] }),
      endpoint(4, 'other.test', { method: 'GET', scheme: 'https', port: 443, path: '/' }),
    ], 'shop.test')

    expect(surface.map((entry) => [entry.origin, entry.findings, entry.endpoints.map((item) => item.path)])).toEqual([
      ['https://shop.test:8443', 1, ['/orders/9', '/orders/10']],
      ['http://shop.test', 0, ['/b']],
    ])
  })
})
