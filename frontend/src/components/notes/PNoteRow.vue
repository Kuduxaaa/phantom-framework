<script setup lang="ts">
/**
 * One note in the list: its title, and under it when it changed, open
 * tasks and how it begins. Click or Enter opens it; right click, Shift+F10
 * or the context-menu key opens its menu; F2 renames it in place (Enter
 * saves, Escape cancels); Delete asks in place (Enter deletes, Escape
 * keeps). Search words are highlighted over the shown, masked text.
 * Rows drag onto folders.
 */

import { computed, nextTick, ref, watch } from 'vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { NoteSummary } from '@/api/notesTypes'
import { plainExcerpt } from '@/utils/notes/inline'
import { openTasks } from '@/utils/notes/listView'
import { maskText } from '@/utils/secrets'
import { shortAge } from '@/utils/shortAge'
import PHighlightText from './PHighlightText.vue'
import PNoteRowMenu from './PNoteRowMenu.vue'

interface Props {
  note:       NoteSummary
  active:     boolean
  query:      string
  renaming:   boolean
  confirming: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{
  open:    []
  rename:  [start: boolean]
  title:   [title: string]
  confirm: [start: boolean]
  remove:  []
}>()

const row = ref<HTMLButtonElement | null>(null)
const field = ref<HTMLInputElement | null>(null)
const deleteButton = ref<HTMLButtonElement | null>(null)
const draft = ref<string>('')

/**
 * The second line: open tasks when there are any, then the text.
 */
const about = computed<string>(() => {
  const text = props.note.excerpt ? maskText(plainExcerpt(props.note.excerpt)) : 'Empty'

  return openTasks(props.note) ? `${props.note.tasks_done} of ${props.note.tasks_total} done · ${text}` : text
})

watch(() => props.renaming, async (on) => {
  if (on) {
    draft.value = props.note.title
    await nextTick()
    field.value?.select()
  }
})

watch(() => props.confirming, async (on) => {
  if (on) {
    await nextTick()
    deleteButton.value?.focus()
  }
})

function finish(save: boolean): void {
  const title = draft.value.trim()

  if (save && title && title !== props.note.title) {
    emit('title', title)
  }

  emit('rename', false)
  void nextTick(() => row.value?.focus())
}

/**
 * Open the context menu from the keyboard, at the row.
 */
function openMenu(): void {
  const element = row.value

  if (!element) {
    return
  }

  const box = element.getBoundingClientRect()

  element.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: box.left + 24, clientY: box.top + box.height / 2 }))
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'F2') {
    event.preventDefault()
    emit('rename', true)
  } else if (event.key === 'Delete') {
    event.preventDefault()
    emit('confirm', true)
  } else if (event.key === 'ContextMenu' || (event.key === 'F10' && event.shiftKey)) {
    event.preventDefault()
    openMenu()
  }
}

function onConfirmKey(event: KeyboardEvent): void {
  if (event.key === 'Escape') {
    event.preventDefault()
    event.stopPropagation()
    emit('confirm', false)
    void nextTick(() => row.value?.focus())
  }
}

function absolute(value: string | null): string {
  return value ? new Date(value).toLocaleString() : ''
}

defineExpose({ focus: () => row.value?.focus() })
</script>

<template>
  <ContextMenu :modal="false">
    <ContextMenuTrigger as-child>
      <div class="p-note-row" :class="{ 'is-active': active, 'is-archived': note.archived_at }">
        <input
          v-if="renaming"
          ref="field"
          v-model="draft"
          class="p-note-row__rename"
          maxlength="200"
          aria-label="Note title"
          @keydown.enter.prevent="finish(true)"
          @keydown.esc.stop.prevent="finish(false)"
          @blur="finish(true)"
        />

        <button
          v-else
          ref="row"
          type="button"
          class="p-note-row__main"
          :aria-current="active ? 'true' : undefined"
          draggable="true"
          data-note-row
          @dragstart="(event) => event.dataTransfer?.setData('application/x-phantom-note', `note:${note.id}`)"
          @click="emit('open')"
          @keydown="onKey"
        >
          <span class="p-note-row__title"><PHighlightText :text="maskText(note.title)" :query="query" /></span>
          <span class="p-note-row__sub">
            <time :datetime="note.updated_at ?? undefined" :title="absolute(note.updated_at)">{{ note.updated_at ? shortAge(new Date(note.updated_at)) : '' }}</time>
            <PHighlightText :text="about" :query="query" />
          </span>
        </button>

        <Transition name="p-note-row-confirm">
          <div v-if="confirming" class="p-note-row__confirm" role="alertdialog" :aria-label="`Delete ${note.title}?`" @keydown="onConfirmKey">
            <span>Delete this note and its revisions?</span>
            <button type="button" @click="emit('confirm', false)">Keep</button>
            <button ref="deleteButton" type="button" class="is-danger" @click="emit('remove')">Delete</button>
          </div>
        </Transition>
      </div>
    </ContextMenuTrigger>

    <PNoteRowMenu :note="note" @rename="emit('rename', true)" @remove="emit('confirm', true)" />
  </ContextMenu>
</template>

<style scoped src="./note-row.css"></style>
