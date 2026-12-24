import { describe, expect, it } from 'vitest'
import { clearMarkers, escapeTemplate, estimateLine, formatSeconds, markSelection, scanTemplate, unescapeFragment } from '../intruder'
import { parseStatuses, resultQuery, resultsExportUrl } from '../intruderQuery'

describe('scanTemplate', () => {
  it('finds positions with their base values and spans', () => {
    const scan = scanTemplate('GET /item?id=§42§&q=§§ HTTP/1.1')

    expect(scan.positions).toEqual([
      { name: '1', start: 13, end: 17, base: '42' },
      { name: '2', start: 20, end: 22, base: '' },
    ])
    expect(scan.open).toBe(false)
    expect(scan.segments.filter((segment) => segment.kind === 'value').map((segment) => segment.text)).toEqual(['42'])
  })

  it('ignores escaped markers and reports an unmatched one', () => {
    expect(scanTemplate('a \\§ b §x§').positions.map((position) => position.base)).toEqual(['x'])
    expect(scanTemplate('a §x').open).toBe(true)
    expect(scanTemplate('\\\\§v§').positions[0]!.base).toBe('v')
  })
})

describe('escaping', () => {
  it('round-trips literal markers and backslashes', () => {
    const raw = 'price=10§ path=C:\\§x'
    const escaped = escapeTemplate(raw)

    expect(scanTemplate(escaped).positions).toEqual([])
    expect(unescapeFragment(escaped)).toBe(raw)
  })
})

describe('markSelection', () => {
  it('wraps the selection and places the caret after it', () => {
    expect(markSelection('id=42&x=1', 3, 5)).toEqual({ text: 'id=§42§&x=1', caret: 7 })
  })

  it('inserts an empty point for an empty selection', () => {
    expect(markSelection('ab', 1, 1)).toEqual({ text: 'a§§b', caret: 3 })
  })

  it('keeps backslashes before a new marker literal', () => {
    const result = markSelection('a\\b', 2, 3)

    expect(result).toEqual({ text: 'a\\\\§b§', caret: 6 })
    expect(scanTemplate((result as { text: string }).text).positions[0]!.base).toBe('b')
  })

  it('refuses overlaps', () => {
    expect(markSelection('§a§bc', 1, 4)).toHaveProperty('error')
  })
})

describe('clearMarkers', () => {
  it('keeps base values and escaped markers', () => {
    expect(clearMarkers('id=§42§ \\§ §§')).toBe('id=42 \\§ ')
  })
})

describe('estimates and results', () => {
  it('formats durations and lines', () => {
    expect(formatSeconds(0.2)).toBe('< 1 s')
    expect(formatSeconds(250)).toBe('4 min 10 s')
    expect(estimateLine({ total: 1240, seconds: 124 } as never)).toBe('1,240 requests · about 2 min 4 s')
  })

  it('maps filters to a query and an export link', () => {
    expect(parseStatuses('200, 302 0 999 abc')).toEqual([200, 302, 0])

    const query = resultQuery({ status: '200 500', matched: true, errors: false, search: ' admin ' }, 'length', 'desc')

    expect(query).toEqual({ sort: 'length', order: 'desc', status: [200, 500], matched: true, search: 'admin' })
    expect(resultsExportUrl(7, 'csv', query, false)).toBe(
      '/api/v1/attacks/7/results/export?format=csv&status=200&status=500&matched=true&search=admin&reveal=false',
    )
  })
})
