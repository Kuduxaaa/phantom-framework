import { describe, expect, it } from 'vitest'
import type { FlowColumn } from '@/composables/useFlowTablePrefs'
import { COLUMN_META } from '@/utils/flowColumns'
import { fitFlowColumns, type FitColumn } from '@/utils/flowFit'

const LAYOUT: FlowColumn[] = ['star', 'id', 'method', 'host', 'path', 'tags', 'status', 'size', 'duration']

const columns = (ids: FlowColumn[] = LAYOUT): FitColumn[] => ids.map((id) => ({ id, size: COLUMN_META[id].size }))

const total = (ids: FlowColumn[]): number => ids.reduce((sum, id) => sum + COLUMN_META[id].size, 0)

const shown = (ids: FlowColumn[], hidden: Set<FlowColumn>): FlowColumn[] => ids.filter((id) => !hidden.has(id))

describe('fitting the history columns', () => {
  it('leaves Tags out while no row has a tag, even when wide', () => {
    const fit = fitFlowColumns(columns(), { available: 1800, hasTags: false })

    expect(fit.hidden.has('tags')).toBe(true)
    expect(fit.sizes.path).toBe(COLUMN_META.path.size)
  })

  it('gives Host no more than its longest name needs, and never less than its minimum', () => {
    const host = (room: number) => fitFlowColumns(columns(), { available: 1800, hasTags: true, host: room }).sizes.host

    expect([host(150), host(20), host(900)]).toEqual([150, COLUMN_META.host.min, COLUMN_META.host.size])
  })

  it('changes nothing when everything fits', () => {
    const fit = fitFlowColumns(columns(), { available: 1800, hasTags: true })

    expect(fit.hidden.size).toBe(0)
    expect(fit.sizes.host).toBe(COLUMN_META.host.size)
  })

  it('applies only the Tags rule before the table is measured', () => {
    const fit = fitFlowColumns(columns(), { available: 0, hasTags: true })

    expect(fit.hidden.size).toBe(0)
  })

  it('shrinks Path and Host softly, then drops Tags, then shrinks them to their minimum', () => {
    const first = fitFlowColumns(columns(), { available: total(LAYOUT) - 40, hasTags: true })

    expect(first.sizes.path).toBe(COLUMN_META.path.size - 40)
    expect(first.sizes.host).toBe(COLUMN_META.host.size)
    expect(first.hidden.has('tags')).toBe(false)

    const soft = fitFlowColumns(columns(), { available: total(LAYOUT) - 150, hasTags: true })

    expect(soft.sizes.path).toBe(200)
    expect(soft.sizes.host).toBe(COLUMN_META.host.size - 30)
    expect(soft.hidden.has('tags')).toBe(false)

    const tight = fitFlowColumns(columns(), { available: 700, hasTags: true })

    expect(tight.hidden.has('tags')).toBe(true)
    expect(tight.sizes.host).toBe(140)
    expect(tight.sizes.path).toBe(144)

    const tighter = fitFlowColumns(columns(), { available: 660, hasTags: true })

    expect(tighter.sizes.path).toBe(COLUMN_META.path.min)
    expect(tighter.sizes.host).toBe(104)
  })

  it('keeps Status, Size and Time and makes the row fit', () => {
    const ids: FlowColumn[] = [...LAYOUT, 'mime', 'source', 'time']

    for (const available of [1100, 900, 760, 700]) {
      const fit = fitFlowColumns(columns(ids), { available, hasTags: true })
      const visible = shown(ids, fit.hidden)

      expect(visible).toEqual(expect.arrayContaining(['status', 'size', 'duration', 'path', 'host']))
      expect(visible.reduce((sum, id) => sum + fit.sizes[id]!, 0)).toBeLessThanOrEqual(available)
    }
  })

  it('drops optional columns in order: Source, Captured at, Type', () => {
    const ids: FlowColumn[] = [...LAYOUT, 'mime', 'source', 'time']
    const floor = total(['star', 'id', 'method', 'status', 'size', 'duration']) + COLUMN_META.path.min + COLUMN_META.host.min
    const fit = fitFlowColumns(columns(ids), { available: floor + COLUMN_META.mime.size, hasTags: true })

    expect(fit.hidden.has('source')).toBe(true)
    expect(fit.hidden.has('time')).toBe(true)
    expect(fit.hidden.has('mime')).toBe(false)
  })

  it('never shrinks a column the user made narrower than its minimum hint', () => {
    const narrowHost = columns().map((column) => (column.id === 'host' ? { ...column, size: 90 } : column))
    const fit = fitFlowColumns(narrowHost, { available: 600, hasTags: false })

    expect(fit.sizes.host).toBe(90)
  })
})
