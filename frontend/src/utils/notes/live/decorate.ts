/**
 * Live Markdown: the note renders as you type, the way Obsidian's live
 * preview does. Headings, emphasis, code, quotes, lists, tasks, links,
 * rules and `[[references]]` are styled in place, and their Markdown
 * marks are hidden everywhere except where the cursor is, so the source
 * is always one click away and never lost.
 */

import { syntaxTree } from '@codemirror/language'
import type { EditorState, Range } from '@codemirror/state'
import { Decoration, type DecorationSet, EditorView, ViewPlugin, type ViewUpdate } from '@codemirror/view'
import type { SyntaxNode } from '@lezer/common'
import { isLinkKind } from '@/utils/notes/links'
import { refLabels, refText, setRefLabels } from './refs'
import { BulletWidget, RefWidget, RuleWidget, TaskWidget } from './widgets'

const REF = /\[\[([a-z]+):(\d+)(?:\|([^\]\n]{1,200}))?\]\]/g
const HIDE = Decoration.replace({})
const MARKS: Record<string, string> = {
  Emphasis:       'cm-pn-em',
  StrongEmphasis: 'cm-pn-strong',
  InlineCode:     'cm-pn-code',
  Strikethrough:  'cm-pn-strike',
  Link:           'cm-pn-link',
}
const HIDDEN_IN = new Set(['Emphasis', 'StrongEmphasis', 'InlineCode', 'Strikethrough', 'Link'])

/**
 * Whether the view being decorated has the cursor; a page only being read
 * hides every mark. Set for the length of one synchronous pass.
 */
let writing = true

/**
 * Whether any selection range touches a span (the cursor is in it).
 */
function touched(state: EditorState, from: number, to: number): boolean {
  return writing && state.selection.ranges.some((range) => range.from <= to && range.to >= from)
}

/**
 * Whether the cursor is on the line of a position.
 */
function onActiveLine(state: EditorState, position: number): boolean {
  const line = state.doc.lineAt(position)

  return touched(state, line.from, line.to)
}

/**
 * Add a decoration to every line a node spans.
 */
function eachLine(state: EditorState, node: SyntaxNode, decoration: Decoration, out: Range<Decoration>[]): void {
  let line = state.doc.lineAt(node.from)

  for (;;) {
    out.push(decoration.range(line.from))

    if (line.to >= node.to || line.number >= state.doc.lines) {
      break
    }

    line = state.doc.line(line.number + 1)
  }
}

/**
 * Hide a mark and one following space.
 */
function hideMark(state: EditorState, node: SyntaxNode, out: Range<Decoration>[]): void {
  const end = state.doc.sliceString(node.to, node.to + 1) === ' ' ? node.to + 1 : node.to

  out.push(HIDE.range(node.from, end))
}

function decorateNode(state: EditorState, node: SyntaxNode, out: Range<Decoration>[]): void {
  const parent = node.parent
  const heading = /^(?:ATX|Setext)Heading(\d)$/.exec(node.name)

  if (heading) {
    out.push(Decoration.line({ class: `cm-pn-h cm-pn-h${heading[1]}` }).range(state.doc.lineAt(node.from).from))

    return
  }

  if (MARKS[node.name] && node.to > node.from) {
    out.push(Decoration.mark({ class: MARKS[node.name] }).range(node.from, node.to))
  }

  switch (node.name) {
    case 'HeaderMark':
      if (parent?.name.startsWith('ATX') && !onActiveLine(state, node.from)) {
        hideMark(state, node, out)
      }
      break

    case 'EmphasisMark':
    case 'StrikethroughMark':
    case 'LinkMark':
    case 'CodeMark':
      if (parent && HIDDEN_IN.has(parent.name) && !touched(state, parent.from, parent.to)) {
        out.push(HIDE.range(node.from, node.to))
      }
      break

    case 'URL':
      if (parent?.name === 'Link' && !touched(state, parent.from, parent.to)) {
        out.push(HIDE.range(node.from, node.to))
      }
      break

    case 'Blockquote':
      eachLine(state, node, Decoration.line({ class: 'cm-pn-quote' }), out)
      break

    case 'QuoteMark':
      if (!onActiveLine(state, node.from)) {
        hideMark(state, node, out)
      }
      break

    case 'FencedCode':
      decorateFence(state, node, out)
      break

    case 'ListMark':
      decorateListMark(state, node, out)
      break

    case 'TaskMarker':
      decorateTask(state, node, out)
      break

    case 'HorizontalRule':
      if (!onActiveLine(state, node.from)) {
        out.push(Decoration.replace({ widget: new RuleWidget() }).range(node.from, node.to))
      }
      break
  }
}

/**
 * A fenced code block: one rounded panel across its lines, with the
 * fence lines quiet unless the cursor is on them.
 */
function decorateFence(state: EditorState, node: SyntaxNode, out: Range<Decoration>[]): void {
  const first = state.doc.lineAt(node.from)
  const last = state.doc.lineAt(node.to)

  for (let number = first.number; number <= last.number; number += 1) {
    const line = state.doc.line(number)
    const edge = number === first.number ? ' cm-pn-fence-start' : number === last.number ? ' cm-pn-fence-end' : ''
    const quiet = edge && !touched(state, line.from, line.to) ? ' cm-pn-fence-mark' : ''

    out.push(Decoration.line({ class: `cm-pn-fence${edge}${quiet}` }).range(line.from))
  }
}

function decorateListMark(state: EditorState, node: SyntaxNode, out: Range<Decoration>[]): void {
  const item = node.parent
  const bullet = /^[-*+]$/.test(state.doc.sliceString(node.from, node.to))

  if (!bullet || onActiveLine(state, node.from)) {
    return
  }

  const task = item?.getChild('Task')

  if (task) {
    hideMark(state, node, out)
  } else {
    out.push(Decoration.replace({ widget: new BulletWidget() }).range(node.from, node.to))
  }
}

function decorateTask(state: EditorState, node: SyntaxNode, out: Range<Decoration>[]): void {
  const checked = /x/i.test(state.doc.sliceString(node.from, node.to))

  if (checked) {
    out.push(Decoration.line({ class: 'cm-pn-done' }).range(state.doc.lineAt(node.from).from))
  }

  if (!onActiveLine(state, node.from)) {
    out.push(Decoration.replace({ widget: new TaskWidget(checked, node.from) }).range(node.from, node.to))
  }
}

/**
 * Whether a position sits inside code, where references are plain text.
 */
function inCode(state: EditorState, position: number): boolean {
  for (let node: SyntaxNode | null = syntaxTree(state).resolveInner(position, 1); node; node = node.parent) {
    if (node.name === 'InlineCode' || node.name === 'FencedCode' || node.name === 'CodeBlock') {
      return true
    }
  }

  return false
}

function decorateRefs(state: EditorState, from: number, to: number, out: Range<Decoration>[]): void {
  const labels = state.field(refLabels)
  const text = state.doc.sliceString(from, to)

  for (const match of text.matchAll(REF)) {
    const start = from + (match.index ?? 0)
    const end = start + match[0].length

    if (!isLinkKind(match[1]!) || inCode(state, start) || touched(state, start, end)) {
      continue
    }

    const shown = refText(labels, match[1]!, Number(match[2]), match[3] ?? null)

    out.push(Decoration.replace({ widget: new RefWidget(match[1]!, Number(match[2]), shown.label, shown.exists) }).range(start, end))
  }
}

/**
 * Every decoration for the visible part of the note.
 */
export function liveDecorations(view: EditorView): DecorationSet {
  const out: Range<Decoration>[] = []
  const { state } = view

  writing = view.hasFocus

  for (const { from, to } of view.visibleRanges) {
    syntaxTree(state).iterate({ from, to, enter: (ref) => decorateNode(state, ref.node, out) })
    decorateRefs(state, state.doc.lineAt(from).from, state.doc.lineAt(to).to, out)
  }

  writing = true

  return Decoration.set(out, true)
}

export const livePreview = ViewPlugin.fromClass(
  class {
    decorations: DecorationSet

    constructor(view: EditorView) {
      this.decorations = liveDecorations(view)
    }

    update(update: ViewUpdate): void {
      const labelsChanged = update.transactions.some((transaction) => transaction.effects.some((effect) => effect.is(setRefLabels)))

      if (update.docChanged || update.viewportChanged || update.selectionSet || update.focusChanged || labelsChanged || syntaxTree(update.startState) !== syntaxTree(update.state)) {
        this.decorations = liveDecorations(update.view)
      }
    }
  },
  { decorations: (plugin) => plugin.decorations },
)
