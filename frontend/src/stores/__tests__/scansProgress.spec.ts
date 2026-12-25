// @vitest-environment happy-dom
import { createPinia, setActivePinia } from 'pinia'
import { expect, it, vi } from 'vitest'

const get = vi.hoisted(() => vi.fn(async () => ({ progress: { crawler: { done: 7, total: 7 }, signature: { done: 2, total: 27 } } })))

vi.mock('@/api/realtime', () => ({ realtime: { on: vi.fn() } }))
vi.mock('@/api/adapters', () => ({ toScan: (scan: unknown) => scan }))
vi.mock('@/api/resources', () => ({ scansApi: { list: async () => [{ id: 4, status: 'PAUSED' }, { id: 3, status: 'COMPLETED' }], engines: async () => [], get } }))
vi.mock('../workspace', () => ({ useWorkspaceStore: () => ({ ready: true }) }))

import { useScansStore } from '../scans'

it('knows how far a paused scan is after a reload', async () => {
  setActivePinia(createPinia())

  const scans = useScansStore()

  await vi.waitFor(() => expect(scans.progress[4]?.signature).toEqual({ done: 2, total: 27 }))
  expect(get).toHaveBeenCalledTimes(1)
})
