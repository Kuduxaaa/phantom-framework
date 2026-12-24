import { describe, expect, it } from 'vitest'
import { MAIN, MORE, OVERVIEW_PATH, PRIMARY, groupOf, holds, viewOfPath } from '@/utils/navItems'

describe('sidebar modules', () => {
  it('reach every module exactly once, beside the agent', () => {
    const listed = ['agent', ...[...MAIN, ...MORE].flatMap((entry) => ('tabs' in entry ? entry.tabs.map((tab) => tab.id) : [entry.id]))]

    expect(new Set(listed).size).toBe(listed.length)
    expect([...listed].sort()).toEqual(PRIMARY.map((item) => item.id).sort())
  })

  it('hold several modules under one entry, each at its own address', () => {
    expect(groupOf('assets')?.id).toBe('targets')
    expect(groupOf('payloads')?.id).toBe('library')
    expect(groupOf('proxy')).toBeNull()

    for (const view of ['targets', 'assets', 'signatures', 'skills', 'payloads', 'workspace']) {
      expect([...MAIN, ...MORE].filter((entry) => holds(entry, view))).toHaveLength(1)
    }

    for (const tab of [...MAIN, ...MORE].flatMap((entry) => ('tabs' in entry ? entry.tabs : []))) {
      expect(tab.path).toBe(PRIMARY.find((item) => item.id === tab.id)?.path)
    }
  })

  it('name the view of a path, the overview included', () => {
    expect(viewOfPath(OVERVIEW_PATH)).toBe('workspace')
    expect(viewOfPath('/')).toBe('workspace')
    expect(viewOfPath('/proxy')).toBe('proxy')
    expect(viewOfPath('/tags/3')).toBe('tags')
  })
})
