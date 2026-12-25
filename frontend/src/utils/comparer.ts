/**
 * Pure helpers behind the Comparer.
 *
 * Turn a captured exchange into the text that is diffed, fold long
 * unchanged stretches of the diff, find where each change starts and
 * decide what a single cell shows (masked, folded or with its changed
 * characters marked). The diff always runs on the original text; masking
 * only happens when a cell is drawn.
 */

import type { ComparerPart } from '@/api/comparerTypes'
import type { FlowDetail, HeaderPair, MessageBody } from '@/api/types'
import { inlineDiff, type DiffRow, type InlinePart } from '@/utils/diff'
import { requestTarget, wireVersion } from '@/utils/httpMessage'
import { detectLanguage, prettyJson, prettyMarkup } from '@/utils/httpSyntax'
import { findSecrets, maskText, maskUrl } from '@/utils/secrets'

export type { ComparerPart }

export type DiffSide = 'left' | 'right'

export type DiffDisplay = { type: 'row'; row: DiffRow; index: number } | { type: 'gap'; start: number; count: number }

export interface DiffCell {
  parts:  InlinePart[]
  masked: boolean
  folded: boolean
}

export interface HeaderChoice {
  name:    string
  differs: boolean
}

export interface ComparerTextOptions {
  part:     ComparerPart
  bodyOnly: boolean
  pretty:   boolean
  ignored:  Set<string>
}

export interface FoldOptions {
  collapse:  boolean
  identical: boolean
  openGaps:  Set<number>
}

export interface CellOptions {
  reveal:    boolean
  openLines: Set<string>
}

export const DEFAULT_IGNORED = ['date', 'age', 'expires', 'last-modified', 'cf-ray', 'x-request-id', 'x-amzn-requestid', 'report-to', 'nel', 'server-timing']

export const CONTEXT = 3

export const FOLD_AT = 8

export const LONG_LINE = 160

/**
 * Headers of the compared part of a flow.
 */
export function headersOf(flow: FlowDetail | null, part: ComparerPart): HeaderPair[] {
  if (!flow) {
    return []
  }

  return part === 'request' ? flow.request_headers : flow.response_headers
}

/**
 * Header names present in either message, flagged when their values
 * differ, for the "Ignore headers" menu.
 */
export function headerChoices(left: FlowDetail | null, right: FlowDetail | null, part: ComparerPart): HeaderChoice[] {
  const a = new Map(headersOf(left, part).map(([name, value]) => [name.toLowerCase(), value]))
  const b = new Map(headersOf(right, part).map(([name, value]) => [name.toLowerCase(), value]))
  const names = [...new Set([...a.keys(), ...b.keys()])].sort()

  return names.map((name) => ({ name, differs: a.get(name) !== b.get(name) }))
}

/**
 * Add or remove a header name from the ignored list. Names compare
 * case-insensitively.
 */
export function toggleHeader(ignored: string[], name: string): string[] {
  const set = new Set(ignored.map((item) => item.toLowerCase()))

  return set.has(name) ? ignored.filter((item) => item.toLowerCase() !== name) : [...ignored, name]
}

/**
 * Body as diffed text: binary bodies become a placeholder, JSON, HTML
 * and XML are put on lines when `pretty` is on.
 */
export function comparerBody(body: MessageBody | null, pretty: boolean): string {
  if (!body?.content) {
    return ''
  }

  if (body.encoding === 'base64') {
    return `[binary body · ${body.size} bytes]`
  }

  if (!pretty) {
    return body.content
  }

  return prettyJson(body.content) ?? (detectLanguage(null, body.content) === 'markup' ? prettyMarkup(body.content) : body.content)
}

/**
 * Start line and the headers that are not ignored, one per line.
 */
export function comparerHead(flow: FlowDetail, options: Pick<ComparerTextOptions, 'part' | 'ignored'>): string[] {
  const line =
    options.part === 'request'
      ? `${flow.method} ${requestTarget(flow)} ${wireVersion(flow.http_version)}`
      : flow.status_code === null
        ? ''
        : `${wireVersion(flow.http_version)} ${flow.status_code}`

  const headers = headersOf(flow, options.part)
    .filter(([name]) => !options.ignored.has(name.toLowerCase()))
    .map(([name, value]) => `${name}: ${value}`)

  return [line, ...headers].filter(Boolean)
}

/**
 * The whole compared text of one side: start line, headers that are not
 * ignored, and the body.
 */
export function comparerText(flow: FlowDetail | null, options: ComparerTextOptions): string {
  if (!flow) {
    return ''
  }

  const body = comparerBody(options.part === 'request' ? flow.request_body : flow.response_body, options.pretty)

  if (options.bodyOnly) {
    return body
  }

  const head = comparerHead(flow, options).join('\n')

  return body ? `${head}\n\n${body}` : head
}

/**
 * Rows to render: long runs of unchanged lines fold into one gap row,
 * keeping a few lines of context around each change.
 */
export function foldRows(rows: DiffRow[], options: FoldOptions): DiffDisplay[] {
  const list: DiffDisplay[] = []

  let index = 0

  while (index < rows.length) {
    if (rows[index]!.kind !== 'same' || !options.collapse || options.identical) {
      list.push({ type: 'row', row: rows[index]!, index })
      index += 1

      continue
    }

    let end = index

    while (end < rows.length && rows[end]!.kind === 'same') end += 1

    const lead = index === 0 ? 0 : CONTEXT
    const tail = end === rows.length ? 0 : CONTEXT
    const hidden = end - index - lead - tail

    if (hidden >= FOLD_AT && !options.openGaps.has(index + lead)) {
      for (let k = index; k < index + lead; k++) list.push({ type: 'row', row: rows[k]!, index: k })

      list.push({ type: 'gap', start: index + lead, count: hidden })

      for (let k = end - tail; k < end; k++) list.push({ type: 'row', row: rows[k]!, index: k })
    } else {
      for (let k = index; k < end; k++) list.push({ type: 'row', row: rows[k]!, index: k })
    }

    index = end
  }

  return list
}

/**
 * Index of the first row of every change block.
 */
export function changeStarts(rows: DiffRow[]): number[] {
  return rows.reduce<number[]>((list, row, index) => {
    if (row.kind !== 'same' && (index === 0 || rows[index - 1]?.kind === 'same')) {
      list.push(index)
    }

    return list
  }, [])
}

/**
 * What a cell shows: masked credentials, a folded long value, or the
 * line with its changed characters marked.
 */
export function diffCell(row: DiffRow, side: DiffSide, index: number, options: CellOptions): DiffCell {
  const text = (side === 'left' ? row.left : row.right) ?? ''

  if (!options.reveal && findSecrets(text).length) {
    return { parts: [{ text: maskText(text), changed: row.kind === 'changed' }], masked: true, folded: false }
  }

  const key = `${index}:${side}`

  if (text.length > LONG_LINE && !options.openLines.has(key)) {
    return { parts: [{ text: `${text.slice(0, LONG_LINE)}…`, changed: row.kind === 'changed' }], masked: false, folded: true }
  }

  if (row.kind === 'changed' && row.left !== null && row.right !== null) {
    const inline = inlineDiff(row.left, row.right)

    return { parts: side === 'left' ? inline.left : inline.right, masked: false, folded: false }
  }

  return { parts: [{ text, changed: false }], masked: false, folded: false }
}

/**
 * Host, path and query of a flow for its slot, with secrets masked.
 */
export function flowLabel(flow: FlowDetail): string {
  try {
    const url = new URL(flow.url)

    return maskUrl(`${url.host}${url.pathname}${url.search}`)
  } catch {
    return maskUrl(flow.url)
  }
}
