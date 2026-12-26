// @vitest-environment happy-dom

/**
 * Automated accessibility checks: components are mounted into a DOM and
 * axe-core runs over them, failing on any violation. Colour contrast is
 * left to the token contrast suite (`contrast.spec.ts`), since a DOM
 * without layout cannot compute it; everything else axe checks applies
 * (names, roles, labels, ARIA attributes, form fields, landmarks).
 */

import axe from 'axe-core'
import { mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest'
import { defineComponent, h, ref } from 'vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PAccessSignIn from '@/components/access/PAccessSignIn.vue'
import PRepeaterFields from '@/components/proxy/repeater/PRepeaterFields.vue'
import PSessionProfileForm from '@/components/workspace/PSessionProfileForm.vue'
import PFindingCvss from '@/components/findings/PFindingCvss.vue'
import PAssetInspector from '@/components/assets/PAssetInspector.vue'
import type { AssetDetail } from '@/api/assetTypes'
import type { Finding } from '@/types'
import PSequencerReport from '@/components/proxy/sequencer/PSequencerReport.vue'
import type { SequencerReport } from '@/api/types'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PSidebar from '@/components/shell/PSidebar.vue'
import { TooltipProvider } from '@/components/ui/tooltip'
import PSortHeader from '@/components/table/PSortHeader.vue'
import PTableStatus from '@/components/table/PTableStatus.vue'
import { createMemoryHistory, createRouter } from 'vue-router'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Workspace } from '@/types'

const mounted: VueWrapper[] = []

beforeEach(() => setActivePinia(createPinia()))

afterEach(() => {
  while (mounted.length) mounted.pop()?.unmount()
  document.body.innerHTML = ''
})

async function violations(component: unknown, props: Record<string, unknown> = {}, stubs: string[] = []): Promise<string[]> {
  const wrapper = mount(component as never, { props, attachTo: document.body, global: { stubs: Object.fromEntries(stubs.map((name) => [name, true])) } })

  mounted.push(wrapper)
  await wrapper.vm.$nextTick()

  const result = await axe.run(wrapper.element as Element, { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } })

  return result.violations.map((item) => `${item.id}: ${item.nodes.map((node) => node.target.join(' ')).join(', ')}`)
}

const REPORT = {
  verdict: 'weak', summary: '12 of 200 tokens repeat.', samples: 200, duplicates: 12, min_length: 32, max_length: 32,
  alphabet: 'hex', estimated_bits: 40.5, bit_limit: 128, flows_read: null,
  positions: [{ position: 0, bits: 3.9, distinct: 16 }, { position: 1, bits: 0, distinct: 1 }],
  fips: [{ name: 'Monobit', passed: false, value: '9100', bounds: '9725 to 10275' }], fips_note: null,
  limitations: ['Statistics cannot prove tokens are unpredictable.'],
} as unknown as SequencerReport

describe('accessibility (axe)', () => {
  it('catches a real violation, so a pass means something', async () => {
    const Bad = defineComponent(() => () => h('div', [h('input', { type: 'text' }), h('button', { type: 'button' })]))

    expect((await violations(Bad)).map((line) => line.split(':')[0])).toEqual(expect.arrayContaining(['label', 'button-name']))
  })

  it('the sign-in screen has a labelled field and a named button', async () => {
    expect(await violations(PAccessSignIn)).toEqual([])
  })

  it('a Sequencer report has no violations', async () => {
    expect(await violations(PSequencerReport, { report: REPORT })).toEqual([])
  })

  it('the Repeater Fields view labels every input and button', async () => {
    const Host = defineComponent(() => {
      const raw = ref('GET /api?q=1 HTTP/1.1\r\nHost: app.test\r\n\r\n')

      return () => h(PRepeaterFields, { modelValue: raw.value, 'onUpdate:modelValue': (value: string) => (raw.value = value) })
    })

    expect(await violations(Host)).toEqual([])
  })

  it('the test account form labels every field', async () => {
    expect(await violations(PSessionProfileForm)).toEqual([])
  })

  it('the CVSS row of a finding has named controls', async () => {
    const finding = { id: 1, severity: 'LOW', cvss_score: '9.8', cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', cvss_version: '3.1', cvss_source: 'computed' } as Finding

    expect(await violations(PFindingCvss, { finding, busy: false })).toEqual([])
  })

  it('the asset inspector has named controls', async () => {
    const asset = {
      id: 1, type: 'subdomain', key: 'api.app.test', value: 'api.app.test', host: 'api.app.test', review: 'discovered', scope: 'in', active: true,
      confidence: 0.9, observation_count: 3, first_seen_at: '2026-11-30T10:00:00Z', last_seen_at: '2026-11-30T12:00:00Z', reviewed_at: null, origin: 'proxy_flow', actor: 'user',
      sources: { proxy_flow: { count: 3, confidence: 0.9, last_seen: '2026-11-30T12:00:00Z' } }, attributes: { ports: [443] }, custom_fields: {}, finding_count: 0,
      bookmarked: false, tag_ids: [], has_note: false, note: null, observations: [], observations_next: null, relations: [], history: [],
    } as AssetDetail

    expect(await violations(PAssetInspector, { asset }, ['PObjectAnnotations'])).toEqual([])
  })

  it('a segmented control is a named radio group', async () => {
    const Host = defineComponent(() => {
      const value = ref<'a' | 'b'>('a')

      return () => h(PSegmented, { options: [{ value: 'a', label: 'Raw' }, { value: 'b', label: 'Fields' }], label: 'View', modelValue: value.value, 'onUpdate:modelValue': (next: 'a' | 'b') => (value.value = next) })
    })

    expect(await violations(Host)).toEqual([])
  })

  it('a form field names the input atoms inside it', async () => {
    const Host = defineComponent(() => () => h('form', [
      h(PFormField, { label: 'Name' }, () => h(PInput, { modelValue: '' })),
      h(PFormField, { label: 'Platform' }, () => h(PSelect, { modelValue: 'a', options: [{ value: 'a', label: 'A' }] })),
    ]))

    expect(await violations(Host)).toEqual([])
  })

  it('the sidebar names every control', async () => {
    const pending = vi.spyOn(globalThis, 'fetch').mockImplementation(() => new Promise<Response>(() => undefined))

    onTestFinished(() => pending.mockRestore())

    const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/:any(.*)*', component: { render: () => null } }] })

    await router.push('/proxy')

    const store = useWorkspaceStore()

    store.current = { name: 'Acme Corp', platform: 'HACKERONE', target_domain: 'acme.test', program_url: null, scope_rules: { in: [], out: [] }, created_at: null, updated_at: null, stats: null } as unknown as Workspace

    const Shell = defineComponent(() => () => h(TooltipProvider, null, () => h('div', [h(PSidebar)])))
    const wrapper = mount(Shell, { attachTo: document.body, global: { plugins: [router] } })

    mounted.push(wrapper)
    await wrapper.vm.$nextTick()

    const result = await axe.run(wrapper.element as Element, { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } })

    expect(result.violations.map((item) => item.id)).toEqual([])
    expect(wrapper.find('[aria-current="page"]').text()).toContain('Proxy')
  })

  it('a data table has sortable headers and named states', async () => {
    const state = { key: 'name', order: 'asc' as const }
    const Table = defineComponent(() => () => h('div', [
      h('table', [h('thead', [h('tr', [h(PSortHeader, { column: 'name', label: 'Name', state }), h(PSortHeader, { column: 'size', label: 'Size', state, numeric: true })])]), h('tbody', [h('tr', [h('td', 'a'), h('td', '1')])])]),
      h('div', { role: 'grid' }, [h('div', { role: 'row' }, [h(PSortHeader, { column: 'name', label: 'Name', state, as: 'div' })])]),
      h(PTableStatus, { loading: true, count: 0, emptyTitle: 'Nothing' }),
      h(PTableStatus, { loading: false, count: 0, error: 'Backend down', emptyTitle: 'Nothing' }),
      h(PTableStatus, { loading: false, count: 0, emptyTitle: 'Nothing yet' }),
    ]))

    const wrapper = mount(Table, { attachTo: document.body })

    mounted.push(wrapper)
    await wrapper.vm.$nextTick()

    expect(wrapper.find('th[aria-sort="ascending"]').exists()).toBe(true)
    expect(wrapper.find('[role="columnheader"][aria-sort="ascending"]').exists()).toBe(true)
    expect(wrapper.find('[role="status"][aria-busy="true"]').exists()).toBe(true)
    expect(wrapper.find('[role="alert"]').text()).toContain('Backend down')

    const result = await axe.run(wrapper.element as Element, { rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } })

    expect(result.violations.map((item) => `${item.id}: ${item.nodes.map((node) => node.target.join(' ')).join(', ')}`)).toEqual([])
  })

  it('an icon-only control carries an accessible name through its label', async () => {
    expect(await violations(PIconButton, { tooltip: 'Close' })).toEqual([])

    const Toggles = defineComponent(() => () => h('div', [
      h('label', [h(PToggle, { modelValue: false }), h('span', 'Follow redirects')]),
      h(PToggle, { modelValue: true, 'aria-label': 'Limit stored bodies' }),
    ]))

    expect(await violations(Toggles)).toEqual([])

    const Nameless = defineComponent(() => () => h(PToggle, { modelValue: false }))

    expect((await violations(Nameless)).map((line) => line.split(':')[0])).toEqual(['button-name'])
  })
})
