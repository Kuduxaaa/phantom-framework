/**
 * The look of the note editor, in the app's tokens: the reading font and
 * measure of the Read view, Geist headings, a vermillion caret, and calm
 * styles for code, quotes, tasks and reference chips. The source theme
 * switches to the mono face for editing raw Markdown. Colours are theme
 * tokens; the dark and light variants differ only in the scheme they tell
 * CodeMirror's base styles, and the editor swaps them with the app theme.
 */

import { EditorView } from '@codemirror/view'
import type { ResolvedTheme } from '@/utils/theme'

const noteStyles: Parameters<typeof EditorView.theme>[0] = {
  '&': {
    color:      'var(--fg-muted)',
    fontSize:   'var(--t-read)',
    background: 'transparent',
  },
  '&.cm-focused':        { outline: 'none' },
  '.cm-scroller':        { fontFamily: 'var(--font-sans)', lineHeight: '1.75', overflow: 'visible' },
  '.cm-content':         { padding: '0 0 24vh', caretColor: 'var(--accent)', minHeight: '320px' },
  '.cm-line':            { padding: '0' },
  '.cm-cursor, .cm-dropCursor': { borderLeft: '2px solid var(--accent)' },
  '&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, .cm-selectionBackground, ::selection': {
    background: 'var(--selection) !important',
  },
  '.cm-placeholder': { color: 'var(--fg-faint)', fontStyle: 'normal' },

  '.cm-pn-h':  { fontFamily: 'var(--font-display)', fontWeight: '650', letterSpacing: '-0.015em', color: 'var(--fg)', lineHeight: '1.35' },
  '.cm-pn-h1': { fontSize: '1.7em', paddingTop: '0.5em' },
  '.cm-pn-h2': { fontSize: '1.36em', paddingTop: '0.4em' },
  '.cm-pn-h3': { fontSize: '1.14em', paddingTop: '0.3em' },
  '.cm-pn-h4, .cm-pn-h5, .cm-pn-h6': { fontSize: '1em', color: 'var(--fg-muted)' },

  '.cm-pn-strong': { fontWeight: '650', color: 'var(--fg)' },
  '.cm-pn-em':     { fontStyle: 'italic' },
  '.cm-pn-strike': { textDecoration: 'line-through', textDecorationColor: 'var(--fg-faint)' },
  '.cm-pn-link':   { color: 'var(--fg)', textDecoration: 'underline', textDecorationColor: 'var(--line-strong)', textUnderlineOffset: '3px' },
  '.cm-pn-code':   {
    fontFamily:   'var(--font-mono)',
    fontSize:     '0.87em',
    padding:      '1px 5px',
    borderRadius: '5px',
    background:   'var(--surface-3)',
    color:        'var(--fg)',
  },

  '.cm-pn-quote': {
    paddingLeft: '16px !important',
    boxShadow:   'inset 2px 0 0 var(--line-strong)',
    color:       'var(--fg-subtle)',
  },
  '.cm-pn-fence': {
    fontFamily: 'var(--font-mono)',
    fontSize:   'var(--t-base)',
    background: 'var(--bg-sunken)',
    padding:    '0 14px !important',
    color:      'var(--fg-muted)',
    boxShadow:  'inset 1px 0 0 var(--line-soft), inset -1px 0 0 var(--line-soft)',
  },
  '.cm-pn-fence-start': {
    borderTopLeftRadius:  '10px',
    borderTopRightRadius: '10px',
    paddingTop:           '6px !important',
    boxShadow:            'inset 1px 0 0 var(--line-soft), inset -1px 0 0 var(--line-soft), inset 0 1px 0 var(--line-soft)',
  },
  '.cm-pn-fence-end': {
    borderBottomLeftRadius:  '10px',
    borderBottomRightRadius: '10px',
    paddingBottom:           '6px !important',
    boxShadow:               'inset 1px 0 0 var(--line-soft), inset -1px 0 0 var(--line-soft), inset 0 -1px 0 var(--line-soft)',
  },
  '.cm-pn-fence-mark': { color: 'var(--fg-faint)', fontSize: 'var(--t-sm)' },

  '.cm-pn-bullet': { display: 'inline-block', width: '1.1em', color: 'var(--fg-faint)' },
  '.cm-pn-task':   {
    position:    'relative',
    top:         '2px',
    width:       'var(--t-read)',
    height:      'var(--t-read)',
    margin:      '0 8px 0 0',
    accentColor: 'var(--fg-muted)',
    cursor:      'pointer',
  },
  '.cm-pn-done':  { color: 'var(--fg-faint)', textDecoration: 'line-through', textDecorationColor: 'var(--fg-faint)' },
  '.cm-pn-rule':  { display: 'inline-block', width: '100%', height: '1px', verticalAlign: 'middle', background: 'var(--line-strong)' },

  '.cm-pn-ref': {
    display:      'inline-block',
    padding:      '0 8px',
    margin:       '0 1px',
    borderRadius: '6px',
    background:   'var(--surface-3)',
    boxShadow:    'inset 0 0 0 1px var(--line)',
    fontSize:     '0.9em',
    lineHeight:   '1.6',
    color:        'var(--fg)',
    cursor:       'pointer',
  },
  '.cm-pn-ref:hover':     { boxShadow: 'inset 0 0 0 1px var(--line-strong)' },
  '.cm-pn-ref.is-missing': { color: 'var(--fg-faint)', textDecoration: 'line-through', cursor: 'default' },
}

export const noteThemes: Record<ResolvedTheme, ReturnType<typeof EditorView.theme>> = {
  dark:  EditorView.theme(noteStyles, { dark: true }),
  light: EditorView.theme(noteStyles, { dark: false }),
}

export const sourceTheme = EditorView.theme({
  '.cm-scroller': { fontFamily: 'var(--font-mono)', fontSize: 'var(--t-base)', lineHeight: '1.7' },
})
