import { describe, expect, it } from 'vitest'
import type { BrowserStep } from '@/api/driveTypes'
import { forwardedKey, mainRequests, requestPath, stepTitle } from '@/utils/browserSteps'

const step = (values: Partial<BrowserStep>): BrowserStep => ({
  id: 1, session: 'main', actor: 'agent', agent_label: null, action: 'open', target: 'https://shop.test/', url: 'https://shop.test/', title: null, status: 'done',
  note: null, requests: [], console: [], dialogs: [], proof: null, picture: false, duration_ms: 1, created_at: null, ...values,
})

describe('browser steps', () => {
  it('say what was done', () => {
    expect(stepTitle(step({}))).toBe('Opened shop.test')
    expect(stepTitle(step({ action: 'click', target: 'Save' }))).toBe('Clicked Save')
    expect(stepTitle(step({ action: 'reload', target: null }))).toBe('Reloaded')
  })

  it('show pages, calls and what was held back, not pictures', () => {
    const requests = [
      { method: 'GET', url: 'https://shop.test/', kind: 'Document', status: 200 },
      { method: 'GET', url: 'https://shop.test/a.png', kind: 'Image', status: 200 },
      { method: 'POST', url: 'https://shop.test/log', kind: 'Ping', status: null, held: true },
    ]

    expect(mainRequests(step({ requests })).map((item) => item.kind)).toEqual(['Document', 'Ping'])
    expect(requestPath(requests[0]!, 'https://shop.test/x')).toBe('/')
    expect(requestPath(requests[0]!, 'https://other.test/')).toBe('shop.test/')
  })

  it('pass typing on and keep the interface shortcuts', () => {
    const key = (value: string, ctrlKey = false) => forwardedKey({ key: value, ctrlKey, metaKey: false, altKey: false })

    expect(key('a')).toEqual({ kind: 'text', text: 'a' })
    expect(key('Enter')).toEqual({ kind: 'key', text: 'Enter' })
    expect(key('F5')).toBeNull()
    expect(key('k', true)).toBeNull()
  })
})
