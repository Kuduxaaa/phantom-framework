/**
 * Build the note editor: CodeMirror with GitHub-flavoured Markdown,
 * history, the live preview (or plain source), and the note's keys:
 * Ctrl/Cmd+B and Ctrl/Cmd+I wrap the selection in bold or italic marks.
 * Saving (Ctrl/Cmd+S) is handled by the page, so it works outside the
 * editor too. Other writers (the agent composer) add their own keys and
 * look through `extensions`, which come before the note's keys. An
 * agent's temporary highlight lives in `agentMark`. The colour scheme
 * follows the app theme while the editor lives.
 */

import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands'
import { markdown, markdownLanguage } from '@codemirror/lang-markdown'
import { Compartment, EditorSelection, EditorState, Prec, Transaction, type Extension } from '@codemirror/state'
import { EditorView, keymap, placeholder as placeholderText } from '@codemirror/view'
import { watch } from 'vue'
import { useTheme } from '@/composables/useTheme'
import { agentMark } from './agentMark'
import { livePreview } from './decorate'
import { languages, liveCodeHighlight } from './highlight'
import { refLabels, setRefLabels, type RefLabels } from './refs'
import { noteThemes, sourceTheme } from './theme'

export type EditMode = 'live' | 'source'

export interface NoteEditorOptions {
  doc:         string
  mode:        EditMode
  placeholder: string
  onChange:    (text: string) => void
  onCaret:     (view: EditorView) => void
  onOpenRef:   (kind: string, id: number) => void
  label?:      string
  extensions?: Extension[]
}

export interface NoteEditor {
  view:      EditorView
  setDoc:    (text: string) => void
  setMode:   (mode: EditMode) => void
  setLabels: (labels: RefLabels) => void
  setPlaceholder: (text: string) => void
  destroy:   () => void
}

/**
 * Wrap the selection (or the word at the caret) in a Markdown mark, or
 * unwrap it when it is already wrapped.
 */
export function wrapSelection(view: EditorView, mark: string): boolean {
  const changes = view.state.changeByRange((range) => {
    const text = view.state.sliceDoc(range.from, range.to)
    const before = view.state.sliceDoc(range.from - mark.length, range.from)
    const after = view.state.sliceDoc(range.to, range.to + mark.length)

    if (before === mark && after === mark) {
      return {
        changes: [{ from: range.from - mark.length, to: range.from }, { from: range.to, to: range.to + mark.length }],
        range:   EditorSelection.range(range.from - mark.length, range.to - mark.length),
      }
    }

    return {
      changes: { from: range.from, to: range.to, insert: `${mark}${text}${mark}` },
      range:   EditorSelection.range(range.from + mark.length, range.to + mark.length),
    }
  })

  view.dispatch(view.state.update(changes, { scrollIntoView: true, userEvent: 'input' }))

  return true
}

const EMPTY_MARKUP = /^\s*(?:>\s?|[-*+]\s(?:\[[ xX]\]\s?)?|\d+[.)]\s)\s*$/

/**
 * Enter on a line that holds only a quote or list marker ends the quote
 * or list, as in Obsidian, instead of continuing it; other lines fall
 * through to the Markdown continuation.
 */
export function endEmptyMarkup(view: EditorView): boolean {
  const { state } = view
  const range = state.selection.main

  if (!range.empty) {
    return false
  }

  const line = state.doc.lineAt(range.head)

  if (range.head !== line.to || !EMPTY_MARKUP.test(line.text)) {
    return false
  }

  view.dispatch({ changes: { from: line.from, to: line.to }, selection: { anchor: line.from }, userEvent: 'delete' })

  return true
}

function modeExtension(mode: EditMode): Extension {
  return mode === 'live' ? livePreview : sourceTheme
}

/**
 * Create the editor inside an element.
 */
export function createNoteEditor(parent: HTMLElement, options: NoteEditorOptions): NoteEditor {
  const modes = new Compartment()
  const schemes = new Compartment()
  const hints = new Compartment()
  const theme = useTheme().resolved

  const view = new EditorView({
    parent,
    state: EditorState.create({
      doc:        options.doc,
      extensions: [
        history(),
        ...(options.extensions ?? []),
        Prec.highest(keymap.of([{ key: 'Enter', run: endEmptyMarkup }])),
        markdown({ base: markdownLanguage, codeLanguages: languages }),
        liveCodeHighlight,
        refLabels,
        agentMark,
        modes.of(modeExtension(options.mode)),
        schemes.of(noteThemes[theme.value]),
        EditorView.lineWrapping,
        EditorView.contentAttributes.of({ 'aria-label': options.label ?? 'Note text', spellcheck: 'true', autocapitalize: 'sentences' }),
        hints.of(placeholderText(options.placeholder)),
        keymap.of([
          { key: 'Mod-b', run: (target) => wrapSelection(target, '**') },
          { key: 'Mod-i', run: (target) => wrapSelection(target, '*') },
          indentWithTab,
          ...historyKeymap,
          ...defaultKeymap,
        ]),
        EditorView.updateListener.of((update) => {
          if (update.docChanged) {
            options.onChange(update.state.doc.toString())
          }

          if (update.docChanged || update.selectionSet || update.focusChanged) {
            options.onCaret(update.view)
          }
        }),
        EditorView.domEventHandlers({
          mousedown: (event) => {
            const chip = (event.target as HTMLElement | null)?.closest<HTMLElement>('.cm-pn-ref')

            if (!chip || chip.classList.contains('is-missing')) {
              return false
            }

            event.preventDefault()
            options.onOpenRef(chip.dataset.kind ?? '', Number(chip.dataset.id))

            return true
          },
        }),
      ],
    }),
  })

  const stopScheme = watch(theme, (next) => view.dispatch({ effects: schemes.reconfigure(noteThemes[next]) }))

  return {
    view,
    setDoc(text) {
      if (text === view.state.doc.toString()) {
        return
      }

      const caret = Math.min(view.state.selection.main.head, text.length)

      view.dispatch({
        changes:     { from: 0, to: view.state.doc.length, insert: text },
        selection:   { anchor: caret },
        annotations: Transaction.addToHistory.of(false),
      })
    },
    setMode(mode) {
      view.dispatch({ effects: modes.reconfigure(modeExtension(mode)) })
    },
    setLabels(labels) {
      view.dispatch({ effects: setRefLabels.of(labels) })
    },
    setPlaceholder(text) {
      view.dispatch({ effects: hints.reconfigure(placeholderText(text)) })
    },
    destroy() {
      stopScheme()
      view.destroy()
    },
  }
}
