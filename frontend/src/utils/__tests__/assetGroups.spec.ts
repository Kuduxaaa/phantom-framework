import { describe, expect, it } from 'vitest'
import type { AssetSummary } from '@/api/assetTypes'
import { groupAssets, hostOf, shortValue } from '../assetGroups'

const asset = (type: string, value: string, host: string | null = null) => ({ type, value, host }) as AssetSummary

describe('groupAssets', () => {
  it('puts what was found on a site under it, the service before its pages, and the rest last', () => {
    const page = asset('endpoint', 'GET http://a.test:81/users?id=1', 'a.test')
    const service = asset('service', 'a.test:81/http', 'a.test')
    const host = asset('ip', '10.0.0.1')
    const groups = groupAssets([asset('technology', 'PHP'), page, host, service])

    expect(groups.map((group) => group.key)).toEqual(['a.test:81', '10.0.0.1', ''])
    expect(groups[0]!.assets).toEqual([service, page])
  })

  it('tells the page from its host', () => {
    const page = asset('endpoint', 'GET http://a.test:81/users?id=1', 'a.test')

    expect([shortValue(page), hostOf(page)]).toEqual(['GET /users?id=1', 'a.test:81'])
  })
})
