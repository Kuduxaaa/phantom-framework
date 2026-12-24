import { beforeEach, describe, expect, it, vi } from 'vitest'

const created: unknown[] = []

vi.mock('@/stores/reports', () => ({
  useReportsStore: () => ({ templates: [{ name: 'bug_bounty', required_meta: [] }], create: async (input: unknown) => { created.push(input); return {} } }),
}))
vi.mock('@/stores/findings', () => ({
  useFindingsStore: () => ({ items: [
    { id: 1, title: 'XSS', severity: 'HIGH', status: 'NEW', affected_url: '', target_identifier: 'a' },
    { id: 2, title: 'Info', severity: 'INFO', status: 'NEW', affected_url: '', target_identifier: 'a' },
  ] }),
}))
vi.mock('@/stores/workspace', () => ({ useWorkspaceStore: () => ({ activeId: null }) }))
vi.mock('@/api/resources', () => ({ notesApi: { list: async () => ({ items: [] }) } }))

const { useNewReportForm } = await import('@/composables/useNewReportForm')

describe('new report evidence', () => {
  beforeEach(() => created.splice(0))

  it('sends the requests picked per chosen finding, and none for findings left out or emptied', async () => {
    const form = useNewReportForm()

    form.reset('bug_bounty')
    form.toggle(form.selected, 1)
    form.setEvidence(1, new Set([11, 12]))
    form.setEvidence(2, new Set([21]))

    expect(await form.submit()).toBe(true)
    expect(created[0]).toMatchObject({ finding_ids: [1], evidence: [{ finding_id: 1, flow_ids: [11, 12] }] })

    form.setEvidence(1, new Set())
    await form.submit()

    expect((created[1] as { evidence: unknown[] }).evidence).toEqual([])
  })
})
