// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeAll, describe, expect, it, vi } from 'vitest'
import PScanMap from '@/components/scans/PScanMap.vue'
import type { SitePage } from '@/api/trafficTypes'
import { siteTree } from '@/utils/scanSite'

const page = (path: string): SitePage => ({ url: `http://a.test${path}`, status: 200, mime: 'text/html', hits: 1, params: [], stage: 'crawler' })

describe('pointing at the scan map', () => {
  beforeAll(() => {
    setActivePinia(createPinia())
    vi.stubGlobal('ResizeObserver', class { observe(): void {} unobserve(): void {} disconnect(): void {} })
  })

  it('fades the rest only while a page is under the pointer', async () => {
    const map = mount(PScanMap, { props: { scanId: 1, tree: siteTree([page('/one'), page('/two')]), research: null, at: null, picked: null, live: true } })
    const first = map.findAll('.p-scan-map__page')[0]!

    await first.trigger('pointerenter')
    expect(map.findAll('.p-scan-map__page.is-dim')).toHaveLength(1)

    await first.trigger('pointerleave')
    expect(map.findAll('.is-dim')).toHaveLength(0)

    await first.trigger('pointerenter')
    await map.setProps({ tree: siteTree([page('/three'), page('/four')]) })
    expect(map.findAll('.is-dim')).toHaveLength(0)
  })
})
