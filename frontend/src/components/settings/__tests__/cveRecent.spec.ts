// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import PCveRecent from '../PCveRecent.vue'
import type { RecentCves } from '@/api/cveTypes'

const RECENT: RecentCves = {
  as_of: new Date().toISOString(), last_7_days: 912, last_30_days: 3871, matching: 1, without_product: 418,
  items: [
    { cve_id: 'CVE-2026-48112', published: new Date().toISOString(), severity: 'critical', score: 9.8, cvss_version: '3.1', summary: 'nginx overflows a header buffer.', exploited: true, epss: 0.6, technologies: ['nginx'] },
    { cve_id: 'CVE-2026-49001', published: new Date().toISOString(), severity: null, score: null, cvss_version: null, summary: 'A session outlives a password change.', exploited: false, epss: null, technologies: [] },
  ],
}

describe('PCveRecent', () => {
  it('shows the counts and each CVE with its rating, or that it has none yet', () => {
    const panel = mount(PCveRecent, { props: { recent: RECENT, failed: false } })
    const rows = panel.findAll('li').map((row) => row.text())

    expect(panel.text()).toContain('3,871')
    expect(rows[0]).toContain('9.8 · CVSS 3.1')
    expect(rows[0]).toContain('Names nginx')
    expect(rows[0]).toContain('Known to be exploited')
    expect(rows[1]).toContain('Not rated yet')
    expect(rows[1]).not.toContain('Names')
  })

  it('says the list is an older one when the last update could not read NVD', () => {
    expect(mount(PCveRecent, { props: { recent: RECENT, failed: true } }).text()).toContain('could not read the new CVEs')
  })

  it('shows no counts before the new CVEs were ever read', () => {
    const panel = mount(PCveRecent, { props: { recent: { as_of: null, last_7_days: 0, last_30_days: 0, matching: 0, without_product: 0, items: [] }, failed: false } })

    expect(panel.text()).toContain('Not read yet')
    expect(panel.find('dl').exists()).toBe(false)
  })
})
