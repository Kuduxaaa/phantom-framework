import { describe, expect, it } from 'vitest'
import { MAIN, MORE_SECTIONS, OVERVIEW_PATH, PRIMARY, SETTINGS, isSharedView, viewOfPath } from '@/utils/navItems'

describe('sidebar modules', () => {
  it('reach every module exactly once, beside the agent', () => {
    const listed = ['agent', ...MAIN.map((item) => item.id), ...MORE_SECTIONS.flatMap((section) => section.items.map((item) => item.id))]

    expect(new Set(listed).size).toBe(listed.length)
    expect([...listed].sort()).toEqual(PRIMARY.map((item) => item.id).sort())
  })

  it('treat the libraries and Settings as shared, vault modules and the agent as the vault', () => {
    expect(isSharedView('signatures')).toBe(true)
    expect(isSharedView(SETTINGS.id)).toBe(true)
    expect(isSharedView('agent')).toBe(false)
    expect(isSharedView('proxy')).toBe(false)
    expect(isSharedView('vaults')).toBe(false)
  })

  it('name the view of a path, the overview included', () => {
    expect(viewOfPath(OVERVIEW_PATH)).toBe('vaults')
    expect(viewOfPath('/')).toBe('vaults')
    expect(viewOfPath('/proxy')).toBe('proxy')
    expect(viewOfPath('/tags/3')).toBe('tags')
  })
})
