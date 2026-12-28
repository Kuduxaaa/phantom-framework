// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Report, ReportSection } from '@/api/reportTypes'
import PReportFindingCard from '@/components/reports/PReportFindingCard.vue'
import { useFindingsStore } from '@/stores/findings'
import type { EvidenceMatch, Finding } from '@/types'

vi.mock('@/composables/useOpenObject', () => ({ useOpenObject: () => vi.fn() }))

const TOKEN = `ghp_${'a1B2c3D4e5F6'.repeat(3)}`

function match(extra: Partial<EvidenceMatch> = {}): EvidenceMatch {
  return { url: 'https://app.test/item?id=1', method: 'GET', status_code: 500, payload: "1'", payloads: null, extracted: null, reflection: 'syntax error', ...extra }
}

function card(matches: EvidenceMatch[], confidence = 'firm') {
  useFindingsStore().items = [{ id: 7, description: '', poc: '', remediation: '', evidence: { matches } } as unknown as Finding]

  const section = { finding_id: 7, evidence_flow_ids: [], finding: { id: 7, exists: true, severity: 'high', status: 'new', confidence } }

  return mount(PReportFindingCard, { props: { report: {} as Report, section: section as unknown as ReportSection } })
}

describe('scanner matches in the report editor', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('shows what was sent and what matched', () => {
    const text = card([match()]).text()

    expect(text).toContain('Scanner matches')
    expect(text).toContain("1'")
    expect(text).toContain('syntax error')
  })

  it('masks a secret in the proof', () => {
    const text = card([match({ payload: `Authorization: Bearer ${TOKEN}`, reflection: `Authorization: Bearer ${TOKEN}` })]).text()

    expect(text).not.toContain(TOKEN)
  })

  it('lists no more matches than the report holds', () => {
    expect(card(Array.from({ length: 25 }, () => match())).findAll('.p-fcard__matches li')).toHaveLength(20)
  })

  it('shows no heading without matches', () => {
    expect(card([]).text()).not.toContain('Scanner matches')
  })
})

describe('confidence in the report editor', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('tags a tentative finding', () => {
    expect(card([], 'tentative').text()).toContain('Tentative')
  })

  it('tags neither a firm nor a certain finding', () => {
    expect(card([], 'firm').text()).not.toContain('Tentative')
    expect(card([], 'certain').text()).not.toContain('Tentative')
  })
})
