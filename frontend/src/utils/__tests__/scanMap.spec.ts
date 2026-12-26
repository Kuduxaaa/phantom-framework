import { describe, expect, it } from 'vitest'
import type { Hypothesis, ResearchStep } from '@/api/researchTypes'
import type { SitePage } from '@/api/trafficTypes'
import { scanMap } from '../scanMap'
import { plainRefs } from '../scanResearch'
import { siteTree } from '../scanSite'

const page = (path: string, params: string[] = []): SitePage => ({ url: `http://a.test${path}`, status: 200, mime: 'text/html', hits: 1, params, stage: 'crawler' })
const idea = (id: number, url: string | null, state = 'open'): Hypothesis => ({ id, url, state, statement: `idea ${id}`, because: '', causes: [] }) as unknown as Hypothesis
const step = (id: number, flow: number | null): ResearchStep => ({ id: flow ?? 0, hypothesis_id: id, flow_id: flow, kind: 'send' }) as unknown as ResearchStep

const PAGES = [page('/about'), page('/shop/cart', ['id']), page('/zebra.php', ['q'])]

describe('scanMap', () => {
  it('puts pages with ideas first, then those that take parameters', () => {
    const map = scanMap(siteTree(PAGES), [idea(1, 'http://a.test/zebra.php?q=1', 'testing'), idea(2, null)], [step(1, 5), step(1, 6), step(1, null)], true)

    expect(map.pages.map((item) => item.name)).toEqual(['/zebra.php', '/shop/cart', '/about'])
    expect(map.ideas.find((item) => item.id === 1)).toMatchObject({ page: 'a.test/zebra.php', tone: 'testing', requests: 2 })
    expect(map.ideas.find((item) => item.id === 2)).toMatchObject({ page: 'a.test', tone: 'idea' })
  })

  it('puts pages with findings before plain ones, with the worst of them', () => {
    const at = (severity: string) => ({ affected_url: 'http://a.test/about?x=1', severity }) as never
    const map = scanMap(siteTree(PAGES), [], [], false, [at('LOW'), at('HIGH')])

    expect(map.pages[0]).toMatchObject({ name: '/about', found: { count: 2, worst: 'HIGH' } })
    expect(map.pages[1]!.found).toBeNull()
  })

  it('never puts two things of a column in the same place', () => {
    const items = [1, 2, 3, 4].map((id) => idea(id, id < 4 ? 'http://a.test/zebra.php' : 'http://a.test/about'))
    const map = scanMap(siteTree(PAGES), items, [], true)
    const gaps = (rows: { y: number }[]): number[] => rows.slice(1).map((row, index) => row.y - rows[index]!.y)

    expect(Math.min(...gaps(map.ideas))).toBeGreaterThanOrEqual(74)
    expect(Math.min(...gaps(map.pages))).toBeGreaterThanOrEqual(42)
    expect(map.height).toBeGreaterThan(Math.max(...map.ideas.map((item) => item.y)))
  })

  it('counts the plain pages that do not fit', () => {
    const map = scanMap(siteTree(Array.from({ length: 900 }, (_, index) => page(`/p${index}`))), [idea(1, null)], [], true)

    expect(map.pages.length + map.hidden!.keys.length).toBe(900)
    expect(map.pages.length).toBeLessThan(20)
  })

  it('says an idea was not tested once the scan is over', () => {
    expect(scanMap(siteTree(PAGES), [idea(1, null)], [], false).ideas[0]).toMatchObject({ state: 'untested', tone: 'settled' })
    expect(scanMap([], [], [], true)).toMatchObject({ sites: [], height: 0 })
  })
})

it('reads the marks of the model as plain numbers', () => {
  expect(plainRefs('see [[flow:12]], [[flow:3|the login]] and allow_url_include')).toBe('see #12, the login and allow_url_include')
})
