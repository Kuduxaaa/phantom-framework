import { describe, expect, it } from 'vitest'
import { folderPath, folderTree, subtreeIds, visibleFolders } from '../notes/folders'
import { parseInline, safeHref, type Inline } from '../notes/inline'
import { formatRef, linkQueryAt, parseRefs } from '../notes/links'
import { parseMarkdown, type Block } from '../notes/markdown'
import { objectRoute, revisionDiff } from '../notes/objects'
import { taskCounts, taskState, toggleTask } from '../notes/tasks'
import type { NoteFolder } from '@/api/notesTypes'
import { maskText } from '../secrets'

function texts(nodes: Inline[]): string {
  return nodes.map((node) => ('text' in node ? node.text : 'children' in node ? texts(node.children) : `[${node.kind}:${node.id}]`)).join('')
}

function allInline(blocks: Block[]): Inline[] {
  return blocks.flatMap((block) => {
    if (block.type === 'paragraph' || block.type === 'heading') return block.inline
    if (block.type === 'list') return block.items.flatMap((item) => item.inline)
    if (block.type === 'quote') return allInline(block.blocks)
    return []
  })
}

function links(nodes: Inline[]): string[] {
  return nodes.flatMap((node) => (node.type === 'link' ? [node.href, ...links(node.children)] : 'children' in node ? links(node.children) : []))
}

describe('references', () => {
  it('parses references outside code only', () => {
    const body = 'See [[finding:3]] and [[flow:812|login replay]].\n`[[flow:1]]`\n```\n[[note:2]]\n```\n[[evidence:4]] [[note:7]]'

    expect(parseRefs(body).map((ref) => [ref.kind, ref.id, ref.alias])).toEqual([
      ['finding', 3, null],
      ['flow', 812, 'login replay'],
      ['note', 7, null],
    ])
  })

  it('formats references and drops characters the syntax cannot hold', () => {
    expect(formatRef('flow', 9)).toBe('[[flow:9]]')
    expect(formatRef('flow', 9, 'a]b|c\nd')).toBe('[[flow:9|a b c d]]')
  })

  it('finds the reference being typed', () => {
    expect(linkQueryAt('see [[', 6)).toEqual({ start: 4, kind: null, query: '' })
    expect(linkQueryAt('see [[fin', 9)).toEqual({ start: 4, kind: null, query: 'fin' })
    expect(linkQueryAt('see [[finding:sto', 17)).toEqual({ start: 4, kind: 'finding', query: 'sto' })
    expect(linkQueryAt('done [[note:1]] x', 17)).toBeNull()
    expect(linkQueryAt('`[[fl', 5)).toBeNull()
  })
})

describe('safe markdown', () => {
  it.each([
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<iframe src="javascript:alert(1)"></iframe>',
    '<a href="javascript:alert(1)">x</a>',
    '<style>body{display:none}</style>',
  ])('keeps raw HTML as text: %s', (source) => {
    const inline = allInline(parseMarkdown(source))

    expect(texts(inline)).toBe(source)
    expect(links(inline)).toEqual([])
  })

  it.each([
    ['[x](javascript:alert(1))', []],
    ['[x](data:text/html;base64,PHNjcmlwdD4=)', []],
    ['[x](vbscript:msgbox)', []],
    ['[x](https://example.com/a)', ['https://example.com/a']],
    ['[mail](mailto:a@example.com)', ['mailto:a@example.com']],
    ['visit https://example.com/path now', ['https://example.com/path']],
  ])('only http(s) and mailto links: %s', (source, expected) => {
    expect(links(parseInline(source))).toEqual(expected)
  })

  it('rejects unsafe hrefs', () => {
    expect(safeHref('javascript:alert(1)')).toBe(false)
    expect(safeHref(' JAVASCRIPT:x')).toBe(false)
    expect(safeHref('https://a.test/"onmouseover=x')).toBe(false)
    expect(safeHref('https://a.test/x')).toBe(true)
  })

  it('parses blocks, tasks with their source lines, and references', () => {
    const blocks = parseMarkdown('# Title\n\nText with **bold** and [[finding:3]].\n\n- [ ] one\n- [x] two\n\n```js\nconst a = 1\n```\n> quoted')

    expect(blocks.map((block) => block.type)).toEqual(['heading', 'paragraph', 'list', 'code', 'quote'])

    const list = blocks[2] as Extract<Block, { type: 'list' }>

    expect(list.items.map((item) => [item.task, item.line])).toEqual([[false, 4], [true, 5]])
    expect((blocks[1] as Extract<Block, { type: 'paragraph' }>).inline.some((node) => node.type === 'ref')).toBe(true)
  })

  it('keeps ordered numbering across blank lines, a start number and continuation lines', () => {
    const loose = parseMarkdown('Two things:\n\n1. **first**\n   still first\n\n2. second\n\nAfter.')

    expect(loose.map((block) => block.type)).toEqual(['paragraph', 'list', 'paragraph'])

    const list = loose[1] as Extract<Block, { type: 'list' }>

    expect([list.ordered, list.start, list.items.length]).toEqual([true, 1, 2])
    expect(texts(list.items[0]!.inline)).toBe('first\nstill first')
    expect(list.items.map((item) => item.line)).toEqual([2, 5])

    const resumed = parseMarkdown('3. third\n4. fourth')[0] as Extract<Block, { type: 'list' }>

    expect([resumed.start, resumed.items.length]).toEqual([3, 2])

    const split = parseMarkdown('1. one\n\n- bullet\n\n2. two')

    expect(split.map((block) => (block.type === 'list' ? `${block.ordered}:${block.start}` : block.type))).toEqual(['true:1', 'false:1', 'true:2'])
  })
})

describe('masking and paragraphs', () => {
  it('keeps line breaks so a masked header value never swallows the next line', () => {
    const blocks = parseMarkdown('Authorization: Bearer abc.def.ghi\n<script>alert(1)</script>')
    const text = texts(allInline(blocks))

    expect(text).toBe('Authorization: Bearer abc.def.ghi\n<script>alert(1)</script>')
    expect(maskText(text)).toContain('<script>alert(1)</script>')
    expect(maskText(text)).not.toContain('abc.def.ghi')
  })
})

describe('tasks', () => {
  it('toggles only the task on the given line', () => {
    const body = '- [ ] one\n- [x] two\ntext\n1. [ ] three'

    expect(toggleTask(body, 0)).toBe('- [x] one\n- [x] two\ntext\n1. [ ] three')
    expect(toggleTask(body, 1)).toBe('- [ ] one\n- [ ] two\ntext\n1. [ ] three')
    expect(toggleTask(body, 2)).toBe(body)
    expect(toggleTask(body, 3)).toBe('- [ ] one\n- [x] two\ntext\n1. [x] three')
    expect(taskCounts(body)).toEqual({ done: 1, total: 3 })
    expect(taskState('- [] nope')).toBeNull()
    expect(taskState('- [ ]')).toBe(false)
    expect(toggleTask('- [ ]', 0)).toBe('- [x]')
  })
})

describe('folders', () => {
  const folders: NoteFolder[] = [
    { id: 1, parent_id: null, name: 'recon', note_count: 0, created_at: null, updated_at: null },
    { id: 2, parent_id: 1, name: 'api', note_count: 0, created_at: null, updated_at: null },
    { id: 3, parent_id: 2, name: 'auth', note_count: 0, created_at: null, updated_at: null },
    { id: 4, parent_id: null, name: 'Attacks', note_count: 0, created_at: null, updated_at: null },
  ]

  it('nests and orders folders', () => {
    const tree = folderTree(folders)

    expect(tree.map((node) => node.folder.name)).toEqual(['Attacks', 'recon'])
    expect(visibleFolders(tree, new Set()).map((node) => [node.folder.name, node.depth])).toEqual([['Attacks', 0], ['recon', 0], ['api', 1], ['auth', 2]])
    expect(visibleFolders(tree, new Set([1])).map((node) => node.folder.name)).toEqual(['Attacks', 'recon'])
  })

  it('knows subtrees and paths', () => {
    expect([...subtreeIds(folders, 1)].sort()).toEqual([1, 2, 3])
    expect(folderPath(folders, 3)).toBe('recon / api / auth')
  })
})

describe('objects and revisions', () => {
  it('routes references to their pages', () => {
    expect(objectRoute('flow', 5)).toEqual({ path: '/proxy', query: { tool: 'history', flow: '5' } })
    expect(objectRoute('note', 2)).toEqual({ path: '/notes', query: { note: '2' } })
  })

  it('summarises revision differences', () => {
    expect(revisionDiff('a\nb', 'a\nb')).toEqual({ added: 0, removed: 0, same: true })
    expect(revisionDiff('a\nb', 'a\nc\nd').same).toBe(false)
  })

describe('markdown tables', () => {
  it('reads a header, alignment and rows, and keeps escaped pipes in a cell', () => {
    const [table] = parseMarkdown(['| Asset | Max |', '|:---|---:|', '| `*.acme.test` | Critical |', String.raw`| a \| b | Low |`].join('\n'))

    expect(table?.type).toBe('table')

    if (table?.type !== 'table') return

    expect(table.align).toEqual(['left', 'right'])
    expect(table.rows).toHaveLength(2)
    expect(JSON.stringify(table.rows[1]![0])).toContain('a | b')
  })

  it('leaves a paragraph with a pipe alone', () => {
    expect(parseMarkdown('this | that')[0]?.type).toBe('paragraph')
  })
})
})
