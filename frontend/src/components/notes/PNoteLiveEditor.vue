<script setup lang="ts">
/**
 * The note's writing surface: Markdown that renders as you type (live),
 * or the plain source.
 *
 * - `[[` opens link suggestions at the caret (arrows, Enter or Tab,
 *   Escape).
 * - `/` at the start of a line opens the block menu (headings, lists,
 *   tasks, quote, code, divider, link).
 * - Selecting text shows a formatting toolbar; its link button turns the
 *   selection into the search for a link.
 * - Reference chips open their object.
 * - An agent's highlight (`markKey`, default `note:<id>`) is drawn
 *   temporarily and cleared with Esc or a click.
 */

import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import type { EditorView } from '@codemirror/view'
import type { NoteLink } from '@/api/notesTypes'
import { useEditorAgentMark } from '@/composables/useAgentMark'
import { useLinkSuggestions, type LinkSuggestion } from '@/composables/useLinkSuggestions'
import { useSlashMenu } from '@/composables/useSlashMenu'
import { createNoteEditor, type EditMode, type NoteEditor } from '@/utils/notes/live/editor'
import type { RefLabels } from '@/utils/notes/live/refs'
import { formatRef, linkQueryAt, type LinkQuery } from '@/utils/notes/links'
import PNoteFormatBar from './PNoteFormatBar.vue'
import PNoteSlashMenu from './PNoteSlashMenu.vue'
import PNoteSuggest from './PNoteSuggest.vue'

interface Props {
  noteId:       number | null
  mode:         EditMode
  links:        NoteLink[]
  markKey?:     string | null
  placeholder?: string
}

const props = withDefaults(defineProps<Props>(), {
  markKey:     null,
  placeholder: 'Start writing…  Type / for blocks, [[ to link a request, finding, target or note.',
})

const body = defineModel<string>({ required: true })

const emit = defineEmits<{ open: [kind: string, id: number] }>()

const host = ref<HTMLElement | null>(null)
const view = shallowRef<EditorView | null>(null)
const context = ref<LinkQuery | null>(null)
const highlighted = ref<number>(0)
const dismissed = ref<boolean>(false)
const caret = ref<{ left: number; top: number }>({ left: 0, top: 0 })
const selection = ref<{ left: number; top: number } | null>(null)
const pointerDown = ref<boolean>(false)

const noteId = computed<number | null>(() => props.noteId)
const { items, loading } = useLinkSuggestions(context, noteId)
const slash = useSlashMenu()
const linking = computed<boolean>(() => context.value !== null && !dismissed.value)
const formatting = computed<boolean>(() => selection.value !== null && !pointerDown.value && !linking.value && !slash.open.value)

const BAR_HALF = 175

let editor: NoteEditor | null = null

useEditorAgentMark(view, () => props.markKey ?? (props.noteId !== null ? `note:${props.noteId}` : null))

function labels(): RefLabels {
  return new Map(props.links.map((link) => [`${link.kind}:${link.id}`, { label: link.alias ?? link.label, exists: link.exists }]))
}

function relative(position: number, below: boolean): { left: number; top: number } | null {
  const coords = view.value?.coordsAtPos(position)
  const frame = host.value?.getBoundingClientRect()

  return coords && frame ? { left: coords.left - frame.left, top: (below ? coords.bottom : coords.top) - frame.top } : null
}

/**
 * Follow the caret: the link or `/` command being typed, the selection
 * toolbar, and where to draw them.
 */
function track(target: EditorView): void {
  const main = target.state.selection.main
  const next = target.hasFocus && main.empty ? linkQueryAt(target.state.doc.toString(), main.head) : null

  if (JSON.stringify(next) !== JSON.stringify(context.value)) {
    context.value = next
    highlighted.value = 0
    dismissed.value = false
  }

  slash.track(target)

  const at = relative(main.head, true)

  if (at) {
    caret.value = { left: Math.max(0, at.left - 12), top: at.top + 6 }
  }

  const start = !main.empty && target.hasFocus ? relative(main.from, false) : null
  const end = start ? relative(main.to, false) : null

  const width = host.value?.clientWidth ?? 0
  const centre = start && end ? (start.top === end.top ? (start.left + end.left) / 2 : start.left + 120) : 0

  selection.value = start ? { left: Math.min(Math.max(centre, BAR_HALF), Math.max(BAR_HALF, width - BAR_HALF)), top: start.top - 8 } : null
}

function choose(item: LinkSuggestion): void {
  const target = view.value
  const current = context.value

  if (!target || !current || !item.kind) {
    return
  }

  const head = target.state.selection.main.head
  const insert = item.id === null ? `[[${item.kind}:` : formatRef(item.kind, item.id)
  const rest = target.state.sliceDoc(head, head + 220).match(/^[^\s\]]*\]\]/)?.[0].length ?? 0

  target.dispatch({ changes: { from: current.start, to: head + rest, insert }, selection: { anchor: current.start + insert.length } })
  target.focus()
}

/**
 * Turn the selection into the search of a new link.
 */
function linkSelection(): void {
  const target = view.value

  if (!target) {
    return
  }

  const { from, to } = target.state.selection.main
  const text = target.state.sliceDoc(from, to).replace(/[\]\n|]/g, ' ').trim()

  target.dispatch({ changes: { from, to, insert: `[[${text}` }, selection: { anchor: from + 2 + text.length } })
  target.focus()
}

/**
 * Keys for the open menu, caught before the editor sees them.
 */
function onKey(event: KeyboardEvent): void {
  let handled = slash.onKey(event)

  if (!handled && linking.value && items.value.length && ['ArrowDown', 'ArrowUp', 'Enter', 'Tab', 'Escape'].includes(event.key)) {
    handled = true

    if (event.key === 'Escape') {
      dismissed.value = true
    } else if (event.key === 'Enter' || event.key === 'Tab') {
      choose(items.value[highlighted.value]!)
    } else {
      highlighted.value = (highlighted.value + (event.key === 'ArrowDown' ? 1 : -1) + items.value.length) % items.value.length
    }
  }

  if (handled) {
    event.preventDefault()
    event.stopPropagation()
  }
}

onMounted(() => {
  editor = createNoteEditor(host.value!, {
    doc:         body.value,
    mode:        props.mode,
    placeholder: props.placeholder,
    onChange:    (text) => (body.value = text),
    onCaret:     track,
    onOpenRef:   (kind, id) => emit('open', kind, id),
  })

  view.value = editor.view
  editor.setLabels(labels())
  focusWhenEmpty()
})

function focusWhenEmpty(): void {
  if (!body.value.trim()) {
    void nextTick(() => editor?.view.focus())
  }
}

watch(body, (text) => editor?.setDoc(text))
watch(() => props.mode, (mode) => editor?.setMode(mode))
watch(() => props.links, () => editor?.setLabels(labels()), { deep: true })
watch(() => props.noteId, () => {
  context.value = null
  editor?.view.dispatch({ selection: { anchor: 0 } })
  focusWhenEmpty()
})

onBeforeUnmount(() => editor?.destroy())

defineExpose({ focus: () => editor?.view.focus() })
</script>

<template>
  <div
    class="p-live"
    @keydown.capture="onKey"
    @focusout="(dismissed = true, slash.close(), (selection = null))"
    @pointerdown="pointerDown = true"
    @pointerup="(pointerDown = false, view && track(view))"
  >
    <div ref="host" class="p-live__host" />

    <PNoteSuggest
      v-if="linking"
      :style="{ left: `${caret.left}px`, top: `${caret.top}px` }"
      :items="items"
      :loading="loading"
      :highlighted="highlighted"
      @choose="choose"
      @hover="(index) => (highlighted = index)"
    />

    <PNoteSlashMenu
      v-if="slash.open.value"
      :style="{ left: `${caret.left}px`, top: `${caret.top}px` }"
      :commands="slash.commands.value"
      :highlighted="slash.highlighted.value"
      @choose="slash.choose"
      @hover="(index) => (slash.highlighted.value = index)"
    />

    <PNoteFormatBar
      v-if="formatting && view && selection"
      :view="view"
      :style="{ left: `${selection.left}px`, top: `${selection.top}px` }"
      @link="linkSelection"
    />
  </div>
</template>

<style scoped>
.p-live {
  position: relative;
}

.p-live__host {
  min-height: 320px;
}
</style>
