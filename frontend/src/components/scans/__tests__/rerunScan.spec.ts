// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import PRerunScanModal from '@/components/scans/PRerunScanModal.vue'
import { useScanRerun } from '@/composables/useScanRerun'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import type { ScanRecord } from '@/types'

const push = vi.hoisted(() => vi.fn(async () => undefined))

vi.mock('vue-router', async (load) => ({ ...(await load<typeof import('vue-router')>()), useRouter: () => ({ push }) }))

function scan(headers?: Record<string, string>): ScanRecord {
  return { id: 4, config: { http: headers ? { headers } : {} } } as unknown as ScanRecord
}

describe('running a scan again', () => {
  let queue: ReturnType<typeof vi.fn>

  beforeEach(() => {
    setActivePinia(createPinia())
    push.mockClear()
    queue = vi.fn(async () => ({ id: 5 }))
    useScansStore().rerun = queue as never
  })

  it('starts at once without extra headers', async () => {
    await useScanRerun().rerun(scan())

    expect(queue).toHaveBeenCalledWith(4, undefined)
    expect(push).toHaveBeenCalledWith('/scans/5')
    expect(useUiStore().dialog).toBeNull()
  })

  it('asks first when the scan had extra headers', async () => {
    await useScanRerun().rerun(scan({ Cookie: 'sid=1' }))

    expect(queue).not.toHaveBeenCalled()
    expect(useUiStore().dialog?.name).toBe('rerun')
  })

  it('offers the menu it left closed, on, with room for its pages', async () => {
    const closed = { id: 4, config: { crawl: { max_pages: 100, menus: false } }, summary: { crawler: { addresses_tried: 16, menus: [{ path: '/a.php', choices: 5, opened: false }, { path: '/portal.php', choices: 159, opened: false }] } } } as unknown as ScanRecord

    await useScanRerun().rerun(closed)

    expect(queue).not.toHaveBeenCalled()
    expect(useUiStore().dialog?.name).toBe('rerun')

    const wrapper = mount(PRerunScanModal, {
      props:  { open: true, scan: closed },
      global: { stubs: { PComposer: { template: '<div><slot /><slot name="footer" /></div>' } } },
    })

    expect(wrapper.text()).toContain('/portal.php')

    await wrapper.find('input[type="number"]').trigger('keydown', { key: 'Enter' })
    await flushPromises()

    expect(queue).toHaveBeenCalledWith(4, { menus: true, max_pages: 200 })
  })

  it('does not ask about a menu the scan opened', async () => {
    await useScanRerun().rerun({ id: 4, config: { crawl: { menus: true } }, summary: { crawler: { menus: [{ path: '/p', choices: 9, opened: true }] } } } as unknown as ScanRecord)

    expect(queue).toHaveBeenCalledWith(4, undefined)
  })

  it('shows the old values and sends what was kept, changed or emptied', async () => {
    const wrapper = mount(PRerunScanModal, {
      props:  { open: true, scan: scan({ Authorization: 'Bearer old', 'X-Team': 'red', 'X-Old': 'a' }) },
      global: { stubs: { PComposer: { template: '<div><slot /><slot name="footer" /></div>' } } },
    })
    const fields = wrapper.findAll('input')

    expect(fields.map((field) => field.element.value)).toEqual(['Bearer old', 'red', 'a'])

    await fields[0]!.setValue('Bearer new')
    await fields[2]!.setValue('')
    await fields[0]!.trigger('keydown', { key: 'Enter' })
    await flushPromises()

    expect(queue).toHaveBeenCalledWith(4, { headers: { Authorization: 'Bearer new', 'X-Team': 'red' } })
    expect(wrapper.emitted('update:open')).toEqual([[false]])
  })
})
