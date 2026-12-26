// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { BrowserSeat } from '@/api/driveTypes'
import PAccessAddAccount from '@/components/proxy/access/PAccessAddAccount.vue'
import { useBrowserDriveStore } from '@/stores/browserDrive'

const api = vi.hoisted(() => ({
  saveAccount: vi.fn(async (_session: string, input: { name?: string }) => ({ id: 7, name: input.name })),
  update:      vi.fn(async () => ({})),
}))

vi.mock('@/api/resources', async (load) => ({
  ...(await load<typeof import('@/api/resources')>()),
  driveApi:           { saveAccount: api.saveAccount },
  sessionProfilesApi: { update: api.update },
}))

function seat(name: string, extra: Partial<BrowserSeat> = {}): BrowserSeat {
  return { name, isolated: name !== 'main', profile_id: null, holder: null, by: null, live: true, busy: false, url: null, ...extra }
}

function form(sessions: BrowserSeat[]) {
  useBrowserDriveStore().drive = { running: true, windowed: false, sessions }

  return mount(PAccessAddAccount, { props: { host: 'app.test' } })
}

describe('adding an account from the browser', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('saves the chosen session under the typed name and role', async () => {
    const wrapper = form([seat('main'), seat('Guest 1')])

    await wrapper.get('[aria-label="Account name"]').setValue('Bob')
    await wrapper.get('[aria-label="Role"]').setValue('customer')
    await wrapper.findAll('.p-access-add__seats button')[1]!.trigger('click')
    await flushPromises()

    expect(api.saveAccount).toHaveBeenCalledWith('Guest 1', { name: 'Bob' })
    expect(api.update).toHaveBeenCalledWith(7, { role: 'customer' })
    expect(wrapper.emitted('added')).toHaveLength(1)
  })

  it('names the account after its session when no name is typed', async () => {
    const wrapper = form([seat('Guest 1')])

    await wrapper.get('.p-access-add__seats button').trigger('click')
    await flushPromises()

    expect(api.saveAccount).toHaveBeenCalledWith('Guest 1', { name: 'Guest 1' })
    expect(api.update).not.toHaveBeenCalled()
  })

  it('offers only open sessions that are not an account yet', () => {
    expect(form([seat('main', { live: false }), seat('Ana', { profile_id: 3 })]).find('.p-access-add__seats').exists()).toBe(false)
  })
})
