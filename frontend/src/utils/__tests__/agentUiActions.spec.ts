import { describe, expect, it, vi } from 'vitest'
import type { UiAction } from '@/api/uiControlTypes'
import { actionRoute, pageRoute, toastText } from '@/utils/uiControl/routes'
import { markKey, runAction, type RunnerDeps } from '@/utils/uiControl/runner'
import { flushUnsaved, registerUnsaved } from '@/utils/uiControl/unsaved'

function action(overrides: Partial<UiAction> = {}): UiAction {
  return {
    action_id:       'a1',
    window:          'w1',
    action:          'open',
    conversation_id: 7,
    agent:           { id: 'agt_1', name: 'Claude Code' },
    ref:             { kind: 'note', id: 4, label: 'Checklist' },
    ...overrides,
  }
}

function deps(overrides: Partial<RunnerDeps> = {}): RunnerDeps & { calls: string[] } {
  const calls: string[] = []

  return {
    calls,
    windowId:  'w1',
    allows:    () => true,
    flush:     async () => (calls.push('flush'), true),
    go:        async (route) => void calls.push(`go ${route.path} ${JSON.stringify(route.query)}`),
    focus:     async (ref) => void calls.push(`focus ${ref.kind}:${ref.id}`),
    highlight: async () => (calls.push('highlight'), true),
    select:    async (_module, ids) => (calls.push(`select ${ids.join(',')}`), ids.length),
    notify:    (text) => void calls.push(`toast ${text}`),
    ...overrides,
  }
}

describe('agent action routes', () => {
  it('maps every openable object to its page', () => {
    expect(actionRoute(action())).toEqual({ path: '/notes', query: { note: '4' } })
    expect(actionRoute(action({ ref: { kind: 'flow', id: 812, label: 'GET a' } }))).toEqual({ path: '/proxy', query: { tool: 'history', flow: '812' } })
    expect(actionRoute(action({ ref: { kind: 'report', id: 2, label: 'R' } }))).toEqual({ path: '/reports', query: { report: '2' } })
    expect(actionRoute(action({ ref: { kind: 'report_section', id: 9, label: 'S', report_id: 2 } }))).toEqual({ path: '/reports', query: { report: '2', section: '9' } })
    expect(actionRoute(action({ ref: { kind: 'comparison', id: 5, label: 'C' } }))?.query.tool).toBe('comparer')
    expect(actionRoute(action({ ref: { kind: 'repeater_tab', id: 3, label: 'T' } }))?.query.tool).toBe('repeater')
    expect(actionRoute(action({ ref: { kind: 'finding', id: 3, label: 'F' } }))).toEqual({ path: '/targets', query: { finding: '3' } })
    expect(actionRoute(action({ action: 'select', module: 'history', refs: [] }))).toEqual({ path: '/proxy', query: { tool: 'history' } })
  })

  it('navigates only to allowed pages', () => {
    expect(pageRoute('proxy/decoder')).toEqual({ path: '/proxy', query: { tool: 'decoder' } })
    expect(pageRoute('reports')).toEqual({ path: '/reports', query: {} })
    expect(pageRoute('notes/graph')).toEqual({ path: '/notes', query: { view: 'graph' } })
    expect(pageRoute('settings/providers')).toEqual({ path: '/settings', query: { section: 'providers' } })
    expect(pageRoute('settings/tokens')).toBeNull()
    expect(pageRoute('../workspace')).toBeNull()
  })

  it('names the agent and what it did', () => {
    expect(toastText(action())).toBe('Claude Code opened note “Checklist”')
    expect(toastText(action({ action: 'select', refs: [{ kind: 'flow', id: 1, label: 'a' }, { kind: 'flow', id: 2, label: 'b' }] }))).toBe('Claude Code selected 2 requests in History')
    expect(toastText(action({ action: 'navigate', target: 'reports', ref: undefined }))).toBe('Claude Code opened Reports')
    expect(markKey({ kind: 'note', id: 4 })).toBe('note:4')
  })
})

describe('running an agent action', () => {
  it('ignores actions for another window', async () => {
    const helpers = deps()

    expect(await runAction(action({ window: 'w2' }), helpers)).toBeNull()
    expect(helpers.calls).toEqual([])
  })

  it('declines when the switch is off, before touching anything', async () => {
    const helpers = deps({ allows: (id) => id !== 7 })

    expect(await runAction(action(), helpers)).toEqual({ op: 'ui.ack', action_id: 'a1', status: 'declined', detail: { reason: 'switched_off' } })
    expect(helpers.calls).toEqual([])
  })

  it('saves unsaved work before moving, and stays when it cannot', async () => {
    const helpers = deps()
    const ack = await runAction(action({ action: 'highlight', highlight: { text: 'login' } }), helpers)

    expect(helpers.calls).toEqual(['flush', 'go /notes {"note":"4"}', 'focus note:4', 'highlight', 'toast Claude Code highlighted text in note “Checklist”'])
    expect(ack).toEqual({ op: 'ui.ack', action_id: 'a1', status: 'done', detail: { found: true } })

    const stuck = deps({ flush: async () => false })
    const refused = await runAction(action(), stuck)

    expect(refused?.status).toBe('failed')
    expect(refused?.detail.reason).toBe('unsaved_work')
    expect(stuck.calls.some((call) => call.startsWith('go'))).toBe(false)
  })

  it('reports selections and failures', async () => {
    const helpers = deps()
    const picked = await runAction(action({ action: 'select', module: 'history', ref: undefined, refs: [{ kind: 'flow', id: 5, label: 'a' }, { kind: 'flow', id: 6, label: 'b' }] }), helpers)

    expect(picked?.detail).toEqual({ matched: 2 })
    expect(helpers.calls).toContain('select 5,6')

    const broken = await runAction(action(), deps({ go: async () => Promise.reject(new Error('no')) }))

    expect(broken?.status).toBe('failed')
  })
})

describe('unsaved work', () => {
  it('flushes every open editor and reports whether all saved', async () => {
    const saved = vi.fn(async () => true)
    const failing = vi.fn(async () => false)
    const stopSaved = registerUnsaved(saved)
    const stopFailing = registerUnsaved(failing)

    expect(await flushUnsaved()).toBe(false)
    expect(saved).toHaveBeenCalledOnce()

    stopFailing()

    expect(await flushUnsaved()).toBe(true)

    stopSaved()
  })
})
