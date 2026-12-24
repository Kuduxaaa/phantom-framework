// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { ExecutiveSummary } from '@/api/executiveTypes'
import { peakOf } from '@/utils/executive'

const summary: ExecutiveSummary = { workspace: 'Acme', generated_at: '2026-12-13T10:00:00Z',
  risk: { open: { critical: 1, high: 2, medium: 0, low: 3, info: 0 }, score: 25, overdue: 2, accepted: 1 },
  trend: Array.from({ length: 12 }, (_, index) => ({ week: `2026-09-${String(index + 1).padStart(2, '0')}`, opened: index > 8 ? 4 : 0, resolved: index === 11 ? 2 : 0 })),
  remediation: { resolved: 5, open: 6, percent: 45.5, median_days: 12 },
  coverage: { targets: 8, tested_recent: 3, never_tested: 2, scans_recent: 4, assets: 40 },
  scope: { included: 3, excluded: 1 },
}

vi.mock('@/api/resources', () => ({ workspaceApi: { executiveSummary: async () => summary } }))

const { default: PWorkspaceExecutive } = await import('@/components/workspace/PWorkspaceExecutive.vue')

describe('executive summary card', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('leads with the risk score and shows progress, coverage and the trend', async () => {
    const wrapper = mount(PWorkspaceExecutive)

    await flushPromises()

    expect(wrapper.find('.p-exec__score strong').text()).toBe('25')
    expect(wrapper.text()).toContain('6 open')
    expect(wrapper.text()).toContain('45.5%')
    expect(wrapper.text()).toContain('3 / 8')
    expect(wrapper.findAll('.p-exec__week')).toHaveLength(12)
    expect(wrapper.find('dd[data-alert="true"]').text()).toBe('2')
    expect(wrapper.find('header a').attributes('href')).toContain('/workspace/executive-summary/export')
  })

  it('leaves the trend out until three weeks have something to show', async () => {
    const trend = summary.trend

    summary.trend = trend.map((week, index) => (index === 11 ? week : { ...week, opened: 0, resolved: 0 }))

    const wrapper = mount(PWorkspaceExecutive)

    await flushPromises()
    summary.trend = trend

    expect(wrapper.find('.p-exec__trend').exists()).toBe(false)
    expect(wrapper.find('.p-exec__score strong').text()).toBe('25')
  })

  it('scales the trend to its tallest week, never below one', () => {
    expect(peakOf([{ week: 'a', opened: 0, resolved: 0 }])).toBe(1)
    expect(peakOf([{ week: 'a', opened: 2, resolved: 5 }])).toBe(5)
  })
})
