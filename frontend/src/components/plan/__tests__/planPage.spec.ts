// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import PPlanPage from '../PPlanPage.vue'
import type { PlanDetail } from '@/stores/plans'

const DETAIL: PlanDetail = {
  plan: {
    id: 3, goal: 'Read another member\u2019s orders', status: 'active', revision: 5, conversation_id: null, target_id: null, facts: [], ready: ['refund'],
    objectives: [
      { key: 'sqli', title: 'SQL injection in the login form', phase: 'initial-access', priority: 0, status: 'completed', outcome: 'finding', severity: 'high', evidence_path: '/workspace/sqli.json', blocked_by: [], any_of: [], required_fact_ids: [], produces_fact_ids: ['session'] },
      { key: 'reset', title: 'Reset token', phase: null, priority: 0, status: 'blocked', blocked_reason: 'The reset mail never arrives', blocked_by: [], any_of: [], required_fact_ids: [], produces_fact_ids: [] },
      { key: 'refund', title: 'Refund an order twice', phase: 'impact', priority: 0, status: 'pending', blocked_by: ['sqli'], any_of: [], required_fact_ids: [], produces_fact_ids: [] },
    ],
  },
  frontier: { plan_id: 3, revision: 5, ready: [{ objective: 'refund', title: 'Refund an order twice', phase: 'impact', priority: 0, inputs: { session: '/workspace/session.json' }, produces: [], outcomes: [], evidence_required_for: [] }] },
  progress: { plan_id: 3, total: 3, pending: 1, active: 0, blocked: 1, completed: 1, cancelled: 0, proven: 1, ready: ['refund'], done: false, won: false, stuck: false, state: 'ready', severity: 'high', blockers: [] },
  paths: { plan_id: 3, paths: [], reach: null },
}

function page(detail: PlanDetail = DETAIL) {
  return mount(PPlanPage, { props: { detail }, global: { stubs: { PBackLink: true } } })
}

describe('PPlanPage', () => {
  it('shows every objective with its outcome, status or the reason it stands still', () => {
    const rows = page().findAll('.p-plan__section')[1]!.findAll('li').map((row) => row.text())

    expect(rows[0]).toContain('SQL injection in the login form')
    expect(rows[0]).toContain('Initial access')
    expect(rows[0]).toContain('Finding')
    expect(rows[1]).toContain('The reset mail never arrives')
    expect(rows[1]).toContain('Blocked')
    expect(rows[2]).toContain('after SQL injection in the login form')
    expect(rows[2]).toContain('Pending')
  })

  it('lists what is ready and says so when no finding builds on another', () => {
    const text = page().text()

    expect(text).toContain('builds on 1 fact')
    expect(text).toContain('No chain yet')
  })

  it('says whether the deepest path is a complete chain', () => {
    const link = { objective: 'sqli', title: 'SQL injection in the login form', outcome: 'finding', evidence_path: '/workspace/sqli.json', severity: 'high', tactic: 'initial-access', via_facts: [] }
    const paths = { plan_id: 3, paths: [{ length: 1, terminal: 'sqli', severity: 'high', links: [link] }], reach: { tactics: ['Initial access'], first: 'Initial access', last: 'Impact', span: 2, from_entry: true, reaches_impact: true, complete: true } }

    expect(page({ ...DETAIL, paths }).text()).toContain('It is a complete chain')
  })
})
