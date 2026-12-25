// @vitest-environment happy-dom

import { flushPromises, mount } from '@vue/test-utils'
import { defineComponent, reactive } from 'vue'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '@/api/http'

const calls: Record<string, unknown>[] = []

const store = reactive({
  active: { id: 7, title: 'Plan', body: 'first', updated_at: 't1' } as Record<string, unknown> | null,
  stale: true,
  async update(_id: number, input: Record<string, unknown>) {
    calls.push(input)

    if (store.stale && !input.resolve_conflict) {
      throw new ApiError(409, 'conflict', 'This note changed since you started editing it', { reason: 'stale', actor: 'agent' })
    }

    return { id: 7, title: input.title, body: input.body, updated_at: 't3' }
  },
  async open() {
    store.active = { id: 7, title: 'Plan', body: 'their version', updated_at: 't2' }
  },
})

vi.mock('@/stores/notes', () => ({ useNotesStore: () => store }))
vi.mock('@/utils/uiControl/unsaved', () => ({ registerUnsaved: () => () => undefined }))

const { useNoteAutosave } = await import('@/composables/useNoteAutosave')

function host() {
  let api!: ReturnType<typeof useNoteAutosave>

  mount(defineComponent({ setup() { api = useNoteAutosave(); return () => null } }))

  return api
}

describe('note edit conflicts', () => {
  beforeEach(() => {
    calls.splice(0)
    store.stale = true
    store.active = { id: 7, title: 'Plan', body: 'first', updated_at: 't1' }
  })

  it('gives a note without a title an empty title field', async () => {
    store.stale = false
    store.active = { id: 7, title: 'Untitled', body: '', updated_at: 't1' }

    const editor = host()

    expect(editor.title.value).toBe('')

    editor.title.value = 'Login flow'
    await editor.save()

    expect(calls[0]).toMatchObject({ title: 'Login flow' })
  })

  it('stops on a stale save and keeps mine as a resolution', async () => {
    const editor = host()

    editor.body.value = 'my version'
    await editor.save()
    await flushPromises()

    expect(calls[0]).toMatchObject({ body: 'my version', base_updated_at: 't1', resolve_conflict: false })
    expect(editor.state.value).toBe('conflict')
    expect(editor.conflict.value).toEqual({ actor: 'agent' })
    expect(editor.body.value).toBe('my version')

    await editor.save()
    expect(calls).toHaveLength(1)

    await editor.keepMine()

    expect(calls[1]).toMatchObject({ body: 'my version', base_updated_at: 't2', resolve_conflict: true })
    expect(editor.state.value).toBe('saved')
    expect(editor.conflict.value).toBeNull()
  })

  it('loads theirs and drops my unsaved edits', async () => {
    const editor = host()

    editor.body.value = 'my version'
    await editor.save()
    await flushPromises()
    editor.loadTheirs()

    expect(editor.body.value).toBe('their version')
    expect(editor.dirty.value).toBe(false)
    expect(editor.conflict.value).toBeNull()
  })
})
