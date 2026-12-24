import { describe, expect, it } from 'vitest'
import type { Hypothesis } from '@/api/researchTypes'
import type { SentRequest, SitePage } from '@/api/trafficTypes'
import { answerTone, mergeTraffic, nearest, pace, pathOf, siteMap, siteRows, siteTree } from '../scanSite'

const page = (url: string, extra: Partial<SitePage> = {}): SitePage => ({ url, status: 200, mime: 'text/html', hits: 1, params: [], stage: 'crawler', ...extra })
const sent = (n: number, extra: Partial<SentRequest> = {}): SentRequest => ({ n, ts: n, stage: 'crawler', method: 'GET', url: 'http://a.test/', status: 200, duration_ms: 1, size: 1, flow_id: null, ...extra })
const idea = (id: number, url: string | null, state = 'open'): Hypothesis => ({ id, url, state, statement: `idea ${id}`, causes: [] }) as unknown as Hypothesis

const PAGES = [page('http://a.test/zebra.php', { params: ['id'] }), page('http://a.test/'), page('http://a.test/shop/cart'), page('https://a.test/shop/')]

describe('siteTree', () => {
  it('nests pages under folders, folders first, one site for http and https', () => {
    const rows = siteRows(siteTree(PAGES), new Set())

    expect(rows.map(({ node, level }) => `${level} ${node.name}`)).toEqual(['0 a.test', '1 shop', '2 cart', '1 zebra.php'])
    expect(rows[1]!.node.page?.url).toBe('https://a.test/shop/')
  })

  it('leaves out what is in a closed folder', () => {
    expect(siteRows(siteTree(PAGES), new Set(['a.test/shop'])).map(({ node }) => node.name)).toEqual(['a.test', 'shop', 'zebra.php'])
  })

  it('keeps a name that cannot be decoded', () => {
    expect(siteTree([page('http://a.test/%zz')])[0]!.children[0]!.name).toBe('%zz')
  })
})

describe('nearest', () => {
  it('climbs to a place that is known', () => {
    const known = new Set(['a.test', 'a.test/shop'])

    expect(nearest('http://a.test/shop/x/y?z=1', known)).toBe('a.test/shop')
    expect(nearest('http://b.test/', known)).toBeNull()
  })
})

describe('siteMap', () => {
  it('hangs ideas on the page they are about, else on the site', () => {
    const map = siteMap(siteTree(PAGES), [idea(1, 'http://a.test/zebra.php?id=1', 'testing'), idea(2, null), idea(3, 'http://a.test/', 'refuted')])
    const of = (key: string) => map.points.find((point) => point.key === key)

    expect(of('idea:1')).toMatchObject({ parent: 'a.test/zebra.php', tone: 'testing' })
    expect(of('idea:2')).toMatchObject({ parent: 'a.test', tone: 'idea' })
    expect(of('idea:3')?.tone).toBe('settled')
    expect(of('a.test/zebra.php')?.tone).toBe('input')
    expect(map.lines).toHaveLength(map.points.length - 1)
  })

  it('stays small on a large site', () => {
    const map = siteMap(siteTree(Array.from({ length: 900 }, (_, index) => page(`http://a.test/${index}`))), [])

    expect(map.points.length).toBe(260)
    expect(map.points[0]!.tone).toBe('site')
  })
})

describe('mergeTraffic', () => {
  it('takes overlapping news once, and links requests to the history', () => {
    const before = { sent: 2, requests: [sent(1), sent(2, { flow_id: 9 })], pages: [page('http://a.test/', { hits: 5 })] }
    const after = mergeTraffic(before, { sent: 3, requests: [sent(2), sent(3)], pages: [page('http://a.test/', { hits: 2 }), page('http://a.test/b')], links: [[1, 7]] })

    expect(after.requests.map((row) => [row.n, row.flow_id])).toEqual([[1, 7], [2, 9], [3, null]])
    expect(after.pages.map((item) => item.hits)).toEqual([5, 1])
    expect(after.sent).toBe(3)
  })
})

it('counts requests per second up to now', () => {
  expect(pace([sent(90), sent(98.2), sent(99.5), sent(99.9)], 100, 3)).toEqual([0, 1, 2])
})

it('reads answers and paths', () => {
  expect([200, 302, 404, 500, null].map(answerTone)).toEqual(['ok', 'moved', 'refused', 'failed', 'failed'])
  expect(pathOf('http://a.test')).toBe('/')
  expect(pathOf('http://a.test/x?y=1')).toBe('/x?y=1')
})
