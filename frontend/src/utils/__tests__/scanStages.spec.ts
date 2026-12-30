import { describe, expect, it } from 'vitest'
import { scanStages } from '../scanStages'

const scan = (status: string, summary = {}, config = {}) => ({ status, engines: ['crawler', 'signature'], config, summary }) as never
const states = (list: { state: string }[]) => list.map((stage) => stage.state)

describe('scanStages', () => {
  it('waits while queued and crawls first', () => {
    expect(states(scanStages(scan('QUEUED'), {}))).toEqual(['waiting', 'waiting', 'waiting'])
    expect(states(scanStages(scan('RUNNING'), {}))).toEqual(['running', 'waiting', 'waiting'])
  })

  it('moves on as later stages report', () => {
    const stages = scanStages(scan('RUNNING'), { crawler: { done: 11, total: 11 }, signature: { done: 5, total: 20 } })

    expect(states(stages)).toEqual(['done', 'running', 'waiting'])
    expect(stages[0]!.text).toBe('11 addresses read')
    expect(stages[1]).toMatchObject({ text: '5 of 20 checks', share: 0.25 })
  })

  it('says what a finished stage did', () => {
    const stages = scanStages(scan('COMPLETED', { crawler: { pages_crawled: 1 }, signature: { signatures: 27, skipped: 1 }, access: {} }), {})

    expect(stages.map((stage) => stage.text)).toEqual(['1 address read', '26 of 27 checks run', 'Repeats requests as your other accounts'])
  })

  it('does not show a planned total when none were skipped', () => {
    const stages = scanStages(scan('COMPLETED', { crawler: { pages_crawled: 1 }, signature: { signatures: 15, skipped: 0 } }), {})

    expect(stages[1]!.text).toBe('15 checks run')
  })

  it('says in a hint why a check was left out, and names where to enable it', () => {
    const skipped = scanStages(scan('COMPLETED', { crawler: { pages_crawled: 1 }, signature: { signatures: 27, skipped: 1 } }), {})
    const whole = scanStages(scan('COMPLETED', { crawler: { pages_crawled: 1 }, signature: { signatures: 15, skipped: 0 } }), {})

    expect(skipped[1]!.hint).toBe('1 blind out-of-band check skipped: set a callback address in Proxy › Callbacks to run it')
    expect(scanStages(scan('COMPLETED', { crawler: {}, signature: { signatures: 27, skipped: 2 } }), {})[1]!.hint).toContain('2 blind out-of-band checks skipped')
    expect(whole[1]!.hint).toBeUndefined()
  })

  it('says when the pages were the same with and without the session', () => {
    expect(scanStages(scan('COMPLETED', { crawler: { pages_crawled: 13, session_unsure: true }, signature: {} }), {})[0]!.text).toBe('The session changed nothing')
  })

  it('reads a finished scan from its summary and says why access was left out', () => {
    expect(states(scanStages(scan('COMPLETED', { crawler: {}, signature: {}, access: {} }), {}))).toEqual(['done', 'done', 'done'])

    const stages = scanStages(scan('COMPLETED', { crawler: {}, signature: {} }), {})

    expect(stages[2]).toMatchObject({ state: 'skipped', text: 'Needs saved accounts and requests' })
  })

  it('names the reason access control was skipped when the scan recorded it', () => {
    const noAccounts = scanStages(scan('COMPLETED', { crawler: {}, signature: {}, access_skipped: 'no_accounts' }), {})
    const noRequests = scanStages(scan('COMPLETED', { crawler: {}, signature: {}, access_skipped: 'no_requests' }), {})

    expect(noAccounts[2]!.text).toContain('Add saved accounts')
    expect(noRequests[2]!.text).toContain('No captured requests')
  })

  it('marks where a scan stopped', () => {
    expect(states(scanStages(scan('FAILED', { crawler: {} }), {}))).toEqual(['done', 'stopped', 'skipped'])
  })

  it('shows the research, and why a scan went without it', () => {
    const with_ = (status: string, research?: object) => ({ status, engines: ['crawler', 'research'], config: { access: { enabled: false } }, summary: research ? { crawler: {}, research } : {} }) as never

    expect(scanStages(with_('RUNNING'), { crawler: { done: 1, total: 1 }, research: { done: 2, total: 5 } })[1]).toMatchObject({ state: 'running', text: '2 of 5 ideas settled' })
    expect(scanStages(with_('COMPLETED', { status: 'done' }), {})[1]).toMatchObject({ state: 'done' })
    expect(scanStages(with_('COMPLETED', { status: 'done', confirmed: 1, tentative: 2, confirmed_by_severity: { high: 1 } }), {})[1]!.text).toBe('1 confirmed (1 high), 2 tentative')
    expect(scanStages(with_('COMPLETED', { status: 'done', confirmed: 0, tentative: 1 }), {})[1]!.text).toBe('0 confirmed findings, 1 tentative')
    expect(scanStages(with_('COMPLETED', { status: 'skipped', reason: 'no_model' }), {})[1]).toMatchObject({ state: 'skipped', text: 'No model connected' })
    expect(scanStages(with_('COMPLETED', { status: 'failed', error: 'x' }), {})[1]!.text).toContain('Stopped early')
  })

  it('shows the built-in checks as one stage and names the one at work', () => {
    const with_ = (status: string, summary = {}) => ({ status, engines: ['crawler', 'reflection', 'headers', 'ssti', 'signature'], config: { access: { enabled: false } }, summary }) as never
    const crawled = { crawler: { done: 1, total: 1 } }

    const running = scanStages(with_('RUNNING'), { ...crawled, reflection: { done: 4, total: 4 }, headers: { done: 1, total: 2 } })

    expect(running.map((stage) => stage.name)).toEqual(['crawler', 'checks', 'signature'])
    expect(running[1]).toMatchObject({ state: 'running', text: 'Security headers, 2 of 3', share: 0.5 })
    expect(states(scanStages(with_('RUNNING'), { ...crawled, ssti: { done: 0, total: 0 }, signature: { done: 1, total: 2 } }))).toEqual(['done', 'done', 'running'])

    const finished = scanStages(with_('COMPLETED', { crawler: {}, reflection: {}, headers: {}, ssti: {}, signature: {} }), {})

    expect(finished[1]).toMatchObject({ state: 'done', text: 'All 3 run', hint: 'Run: Reflected input, Security headers, Template injection' })
    expect(scanStages(with_('FAILED', { crawler: {}, reflection: {} }), {})[1]!.state).toBe('stopped')
  })

  it('leaves out what was not asked for', () => {
    expect(scanStages(scan('COMPLETED', {}, { access: { enabled: false } }), {}).map((stage) => stage.name)).toEqual(['crawler', 'signature'])
  })
})
