<script setup lang="ts">
/**
 * The composer's writing surface: the notes' CodeMirror editor in source
 * mode, so `[[` mentions of requests, findings, notes and targets work
 * as in a note (suggestions open above the caret); `mention()` starts
 * one at the caret for the composer's + button. One line tall at rest,
 * it grows with the draft to 40% of the window, then scrolls. Enter
 * sends, Shift+Enter starts a new line, Escape stops running work.
 */

import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { insertNewlineAndIndent } from '@codemirror/commands'
import { Prec } from '@codemirror/state'
import { EditorView, keymap } from '@codemirror/view'
import { useLinkSuggestions, type LinkSuggestion } from '@/composables/useLinkSuggestions'
import { createNoteEditor, type NoteEditor } from '@/utils/notes/live/editor'
import { formatRef, linkQueryAt, type LinkQuery } from '@/utils/notes/links'
import { mentionQueryAt, type MentionQuery } from '@/utils/mentionQuery'
import { DUTIES } from '@/utils/team'
import PNoteSuggest from '@/components/notes/PNoteSuggest.vue'
import { t } from '@/i18n'
import { useTeamStore } from '@/stores/team'

interface Props {
  placeholder: string
}

const props = defineProps<Props>()

const text = defineModel<string>({ required: true })

const emit = defineEmits<{ submit: []; escape: [] }>()

const team = useTeamStore()

const host = ref<HTMLElement | null>(null)
const view = shallowRef<EditorView | null>(null)
const context = ref<LinkQuery | null>(null)
const atContext = ref<MentionQuery | null>(null)
const highlighted = ref<number>(0)
const dismissed = ref<boolean>(false)
const caret = ref<{ left: number; bottom: number }>({ left: 0, bottom: 0 })

const { items: refItems, loading: refLoading } = useLinkSuggestions(context, ref(null))

/**
 * The user's enabled agents as suggestions, filtered by what is typed
 * after `@`. kind/id are null, so the list shows just the name and duty.
 */
const agentItems = computed<LinkSuggestion[]>(() => {
  const query = (atContext.value?.query ?? '').toLowerCase()
  const dutyOf = (duty: string): string => DUTIES.find((item) => item.value === duty)?.label ?? duty

  return team.agents
    .filter((agent) => agent.enabled && agent.name.toLowerCase().includes(query))
    .slice(0, 8)
    .map((agent) => ({ key: `agent:${agent.id}`, kind: null, id: null, label: `@${agent.name}`, sub: agent.about || (dutyOf(agent.duty) === agent.name ? '' : dutyOf(agent.duty)) }))
})

const items = computed<LinkSuggestion[]>(() => (atContext.value ? agentItems.value : refItems.value))
const loading = computed<boolean>(() => (atContext.value ? false : refLoading.value))
const suggesting = computed<boolean>(() => Boolean((context.value || (atContext.value && agentItems.value.length)) && !dismissed.value))

let editor: NoteEditor | null = null

const compact = Prec.highest(EditorView.theme({
  '&':            { fontSize: '14px', color: 'var(--fg)' },
  '.cm-scroller': { fontFamily: 'var(--font-sans)', lineHeight: '1.6', maxHeight: '40vh', overflowX: 'hidden', overflowY: 'auto', scrollbarWidth: 'none' },
  '.cm-content':  { padding: '0', minHeight: '22px', fontFamily: 'var(--font-sans)' },
}))

const keys = Prec.highest(keymap.of([
  { key: 'Enter', run: () => (emit('submit'), true) },
  { key: 'Shift-Enter', run: insertNewlineAndIndent },
  { key: 'Escape', run: () => (emit('escape'), true) },
]))

function track(target: EditorView): void {
  const main = target.state.selection.main
  const body = target.state.doc.toString()
  const live = target.hasFocus && main.empty
  const next = live ? linkQueryAt(body, main.head) : null
  const at = live && !next && team.agents.length ? mentionQueryAt(body, main.head) : null

  if (JSON.stringify(next) !== JSON.stringify(context.value) || JSON.stringify(at) !== JSON.stringify(atContext.value)) {
    context.value = next
    atContext.value = at
    highlighted.value = 0
    dismissed.value = false
  }

  const coords = target.coordsAtPos(main.head)
  const frame = host.value?.getBoundingClientRect()

  if (coords && frame) {
    caret.value = { left: Math.max(0, coords.left - frame.left - 12), bottom: frame.bottom - coords.top + 8 }
  }
}

function choose(item: LinkSuggestion): void {
  const target = view.value

  if (!target) {
    return
  }

  const head = target.state.selection.main.head
  const mentionAt = atContext.value

  if (mentionAt) {
    const insert = `${item.label} `
    const rest = target.state.sliceDoc(head, head + 60).match(/^[^\s@]*/)?.[0].length ?? 0

    target.dispatch({ changes: { from: mentionAt.start, to: head + rest, insert }, selection: { anchor: mentionAt.start + insert.length } })
    target.focus()

    return
  }

  const current = context.value

  if (!current || !item.kind) {
    return
  }

  const insert = item.id === null ? `[[${item.kind}:` : formatRef(item.kind, item.id)
  const rest = target.state.sliceDoc(head, head + 220).match(/^[^\s\]]*\]\]/)?.[0].length ?? 0

  target.dispatch({ changes: { from: current.start, to: head + rest, insert }, selection: { anchor: current.start + insert.length } })
  target.focus()
}

/**
 * Suggestion keys, caught before the editor's own Enter and Escape.
 */
function onKey(event: KeyboardEvent): void {
  if (!suggesting.value || !items.value.length || !['ArrowDown', 'ArrowUp', 'Enter', 'Tab', 'Escape'].includes(event.key)) {
    return
  }

  event.preventDefault()
  event.stopPropagation()

  if (event.key === 'Escape') {
    dismissed.value = true
  } else if (event.key === 'Enter' || event.key === 'Tab') {
    choose(items.value[highlighted.value]!)
  } else {
    highlighted.value = (highlighted.value + (event.key === 'ArrowDown' ? 1 : -1) + items.value.length) % items.value.length
  }
}

/**
 * Start a `[[` mention at the caret, with a space before it when the
 * caret follows a word.
 */
function mention(): void {
  const target = view.value

  if (!target) {
    return
  }

  const head = target.state.selection.main.head
  const before = head > 0 ? target.state.sliceDoc(head - 1, head) : ''
  const insert = before && !/\s/.test(before) ? ' [[' : '[['

  target.focus()
  target.dispatch({ changes: { from: head, insert }, selection: { anchor: head + insert.length } })
}

onMounted(() => {
  void team.loadAgents().catch(() => undefined)

  editor = createNoteEditor(host.value!, {
    doc:         text.value,
    mode:        'source',
    placeholder: props.placeholder,
    label:       t('agent.composer.editorLabel'),
    extensions:  [keys, compact],
    onChange:    (value) => (text.value = value),
    onCaret:     track,
    onOpenRef:   () => undefined,
  })

  view.value = editor.view
})

watch(text, (value) => editor?.setDoc(value))
watch(() => props.placeholder, (value) => editor?.setPlaceholder(value))

onBeforeUnmount(() => editor?.destroy())

defineExpose({ focus: () => editor?.view.focus(), mention })
</script>

<template>
  <div class="p-cedit" @keydown.capture="onKey" @focusout="dismissed = true">
    <div ref="host" class="p-cedit__host" />

    <PNoteSuggest
      v-if="suggesting"
      class="p-cedit__suggest"
      :style="{ left: `${caret.left}px`, bottom: `${caret.bottom}px`, top: 'auto' }"
      :items="items"
      :loading="loading"
      :highlighted="highlighted"
      @choose="choose"
      @hover="(index) => (highlighted = index)"
    />
  </div>
</template>

<style scoped>
.p-cedit {
  position: relative;
}

.p-cedit__host {
  min-height: 22px;
}
</style>
