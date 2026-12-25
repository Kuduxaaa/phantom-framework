// @vitest-environment happy-dom

import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useAgentConversationsStore } from '@/stores/agentConversations'

const saved = new Map<string, string>()

describe('the kept choice to be asked', () => {
  beforeEach(() => {
    saved.clear()
    vi.stubGlobal('localStorage', {
      getItem:    (key: string) => saved.get(key) ?? null,
      setItem:    (key: string, value: string) => saved.set(key, value),
      removeItem: (key: string) => saved.delete(key),
    })
    setActivePinia(createPinia())
  })

  it('carries asking over to the next conversation, and never running freely', () => {
    const store = useAgentConversationsStore()

    store.draftBypass = false
    store.startNew()
    expect(store.draftChoice).toBe(false)

    store.draftBypass = true
    store.startNew()
    expect(store.draftChoice).toBeNull()
  })
})
