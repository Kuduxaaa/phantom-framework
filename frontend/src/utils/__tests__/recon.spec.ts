/**
 * How a recon run reads: issues by weight, facts without blanks.
 */

import { describe, expect, it } from 'vitest'
import type { ReconCheck, ReconRun } from '@/api/reconTypes'
import { reconFacts, reconHost, reconIssues, reconTechnologies } from '@/utils/recon'

const check = (id: string, state: ReconCheck['state'], severity: ReconCheck['severity']): ReconCheck =>
  ({ id, state, severity, title: id, text: '', cwe: null, fix: null, url: null, suspected: false, finding_id: null })

const page = (technologies: { name: string; version: string | null }[]) => ({ url: 'https://lab.com/', status: 200, title: 'Lab', location: null, flow_id: 1, technologies })

const run = (result: ReconRun['result']): ReconRun => ({
  id: 1, host: 'lab.com', port: null, active: true, status: 'completed', actor: 'user', steps: [], issues: 0, title: null, subdomains: 0, error: null, created_at: '2026-12-24T00:00:00Z', finished_at: null, result, checks: [],
})

describe('recon', () => {
  it('writes the host with an unusual port', () => {
    expect(reconHost({ host: 'lab.com', port: null })).toBe('lab.com')
    expect(reconHost({ host: 'lab.com', port: 8443 })).toBe('lab.com:8443')
    expect(reconHost({ host: '::1', port: 8443 })).toBe('[::1]:8443')
  })

  it('keeps only issues, the worst first', () => {
    expect(reconIssues([check('a', 'warn', 'low'), check('b', 'ok', 'info'), check('c', 'bad', 'high')]).map((item) => item.id)).toEqual(['c', 'a'])
  })

  it('names a technology once, with its version', () => {
    expect(reconTechnologies(run({ web: { pages: [page([{ name: 'nginx', version: null }]), page([{ name: 'nginx', version: '1.25' }])] } }))).toEqual([{ name: 'nginx', version: '1.25' }])
  })

  it('leaves out what was not learned', () => {
    expect(reconFacts(run({}))).toEqual([])
    expect(reconFacts(run({ ports: { address: '192.0.2.1', checked: 60, open: [] } })).map((fact) => [fact.label, fact.value])).toEqual([['Address', '192.0.2.1'], ['Open ports', 'None']])
  })
})
