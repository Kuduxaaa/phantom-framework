// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import type { Finding } from '@/types'
import PFindingCvss from '@/components/findings/PFindingCvss.vue'

function finding(extra: Partial<Finding> = {}): Finding {
  return {
    id: 1,
    title: 'SQL injection',
    severity: 'MEDIUM',
    cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    cvss_score: '7.5',
    cvss_version: '3.1',
    cvss_source: 'computed',
    ...extra,
  } as Finding
}

describe('CVSS reconciled with a hand-set severity', () => {
  it('shows the base rating and flags a severity that was adjusted down', () => {
    const wrapper = mount(PFindingCvss, { props: { finding: finding(), busy: false } })
    const text = wrapper.text()

    expect(text).toContain('7.5')
    expect(text).toContain('High')
    expect(text).toContain('Severity is set to Medium')
    expect(text).toContain('rates it High')
  })

  it('says nothing when the severity matches the score', () => {
    const wrapper = mount(PFindingCvss, { props: { finding: finding({ severity: 'HIGH' }), busy: false } })

    expect(wrapper.text()).not.toContain('Severity is set to')
  })

  it('keeps the metric editor hidden until Edit, even when the severity matches the band', async () => {
    const wrapper = mount(PFindingCvss, { props: { finding: finding({ severity: 'HIGH' }), busy: false } })

    expect(wrapper.find('form.p-cvss__editor').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('Missing')

    await wrapper.get('button').trigger('click')

    expect(wrapper.find('form.p-cvss__editor').exists()).toBe(true)
    expect(wrapper.text()).not.toContain('Missing AV')
  })
})
