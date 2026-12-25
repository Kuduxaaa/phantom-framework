import { describe, expect, it } from 'vitest'
import { ref } from 'vue'
import { useLiveHold } from '@/composables/useLiveHold'

interface Row { id: number }

const rows = (...ids: number[]): Row[] => ids.map((id) => ({ id }))

describe('useLiveHold', () => {
  it('shows the live list until it is paused', () => {
    const source = ref<Row[]>(rows(2, 1))
    const hold = useLiveHold(source)

    expect(hold.display.value).toEqual(rows(2, 1))
    expect(hold.held.value).toBe(0)
  })

  it('freezes the view and counts what arrives while paused', () => {
    const source = ref<Row[]>(rows(2, 1))
    const hold = useLiveHold(source)

    hold.pause()
    source.value = rows(4, 3, 2, 1)

    expect(hold.display.value).toEqual(rows(2, 1))
    expect(hold.held.value).toBe(2)
  })

  it('flushes to the live list on resume', () => {
    const source = ref<Row[]>(rows(2, 1))
    const hold = useLiveHold(source)

    hold.pause()
    source.value = rows(4, 3, 2, 1)
    hold.resume()

    expect(hold.paused.value).toBe(false)
    expect(hold.display.value).toEqual(rows(4, 3, 2, 1))
    expect(hold.held.value).toBe(0)
  })

  it('toggles between held and live', () => {
    const source = ref<Row[]>(rows(1))
    const hold = useLiveHold(source)

    hold.toggle()
    expect(hold.paused.value).toBe(true)
    hold.toggle()
    expect(hold.paused.value).toBe(false)
  })

  it('counts only items absent from the snapshot, so a deletion is not counted', () => {
    const source = ref<Row[]>(rows(3, 2, 1))
    const hold = useLiveHold(source)

    hold.pause()
    source.value = rows(3, 1)

    expect(hold.held.value).toBe(0)
  })
})
