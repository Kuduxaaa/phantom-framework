import { describe, expect, it } from 'vitest'
import type { SentRequest, SitePage } from '@/api/trafficTypes'
import { answerTone, isNamed, mergeTraffic, nearest, pace, pageKind, pathOf, siteRows, siteTree, withHistory } from '../scanSite'

const page = (url: string, extra: Partial<SitePage> = {}): SitePage => ({ url, status: 200, mime: 'text/html', hits: 1, params: [], stage: 'crawler', ...extra })
const sent = (n: number, extra: Partial<SentRequest> = {}): SentRequest => ({ n, ts: n, stage: 'crawler', method: 'GET', url: 'http://a.test/', status: 200, duration_ms: 1, size: 1, flow_id: null, ...extra })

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

describe('isNamed', () => {
  it('keeps pages and leaves out what only probes the path', () => {
    const real = ['/', '/hello.php', '/.env', '/.git/config', '/a%20b', '/страница', '/./shop/']
    const probes = ['/%20/', '/%0a', '/%00/', '/..;/', '/*', '/%3f', '/.html', '/x/%09']

    expect(real.filter((path) => !isNamed(`http://a.test${path}`))).toEqual([])
    expect(probes.filter((path) => isNamed(`http://a.test${path}`))).toEqual([])
  })

  it('reads the kind of a page from its ending', () => {
    expect(['a.php', 'app.js', 'api.json', 'about'].map(pageKind)).toEqual(['code', 'script', 'data', 'page'])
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

describe('withHistory', () => {
  it('keeps distinct unrecorded page requests and merges a later history link by scan number', () => {
    const rows = withHistory([sent(1), sent(2)], [sent(2, { flow_id: 30 }), sent(3)])

    expect(rows.map((row) => [row.ts, row.flow_id])).toEqual([[1, null], [2, 30], [3, null]])
  })

  it('puts what the history kept before the listed requests, each once', () => {
    const rows = withHistory([sent(70, { flow_id: 70 }), sent(71, { flow_id: 71 }), sent(72, { flow_id: 72 })], [sent(5, { flow_id: 72 }), sent(6)])

    expect(rows.map((row) => [row.n, row.flow_id])).toEqual([[-2, 70], [-1, 71], [5, 72], [6, null]])
  })
})
