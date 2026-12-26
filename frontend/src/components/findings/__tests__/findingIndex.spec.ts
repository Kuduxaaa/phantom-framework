// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'
import type { Finding } from '@/types'
import PFindingIndex from '../PFindingIndex.vue'

const finding = (id: number, title: string, severity = 'HIGH'): Finding =>
  ({ id, title: `${title}: GET http://lab.localhost/p${id}`, severity, status: 'NEW', cwe_id: title, signature_id: title, affected_url: `http://lab.localhost/p${id}`, target_identifier: 'http://lab.localhost', created_at: new Date() }) as unknown as Finding

function list(findings: Finding[], read: number | null = null) {
  return mount(PFindingIndex, {
    props:    { findings, read, follow: true },
    global:   { stubs: { PFindingRowMenu: { template: '<div><slot :on-key="() => {}" /></div>' } } },
    attachTo: document.body,
  })
}

const rows = (view: ReturnType<typeof list>): (string | undefined)[] => view.findAll('[data-row]').map((row) => row.attributes('data-row'))

describe('PFindingIndex', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('walks the rows with the arrow keys and reads as it goes', async () => {
    const view = list([finding(1, 'Open redirect', 'CRITICAL'), finding(2, 'SQL injection', 'LOW')], 1)

    await view.find('[data-row="f1"]').trigger('keydown', { key: 'ArrowDown' })

    expect(view.emitted('open')?.at(-1)).toEqual([2])
    expect(view.findAll('[data-row][tabindex="0"]')).toHaveLength(1)
    view.unmount()
  })

  it('starts a long list folded but for the first weakness, and opens the one being read', async () => {
    const many = [...Array.from({ length: 25 }, (_, at) => finding(at + 1, 'SQL injection', 'CRITICAL')), ...Array.from({ length: 25 }, (_, at) => finding(at + 101, 'Weak cookie', 'LOW'))]
    const view = list(many)

    expect(rows(view)).toHaveLength(27)

    await view.setProps({ read: 110 })

    expect(rows(view)).toContain('f110')
    view.unmount()
  })
})
