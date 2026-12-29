<script setup lang="ts">
/**
 * One file in the explorer, as a list row or a grid tile: type icon,
 * name (renamed in place with F2 or the menu), bookmark, quarantine and
 * agent marks, then type, size and when it changed. Click or Enter
 * opens; the box in place of the icon, or Ctrl, Cmd or Shift with a
 * click, selects. Delete
 * moves to the trash (in the trash it asks, in the row, to delete for
 * good). It drags onto a folder to move, with the rest of the selection.
 * The right-click menu holds every action (`utils/menus/file.ts`).
 */

import { computed, nextTick, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { ResearchFile } from '@/api/fileTypes'
import { useFileActions } from '@/composables/useFileActions'
import { t } from '@/i18n'
import { timeAgo } from '@/i18n/format'
import { useFilesStore } from '@/stores/files'
import { kindIcon, utcDate } from '@/utils/files/kinds'
import { formatBytes } from '@/utils/format'
import { fileMenu, type FileAction } from '@/utils/menus/file'

interface Props {
  file:     ResearchFile
  selected: boolean
  tile?:    boolean
}

const props = withDefaults(defineProps<Props>(), {
  tile: false,
})

const emit = defineEmits<{
  pick:  [mode: 'add' | 'range']
  open:  []
}>()

const files = useFilesStore()
const actions = useFileActions()

const editing = ref<boolean>(false)
const confirming = ref<boolean>(false)
const draft = ref<string>('')
const field = ref<HTMLInputElement | null>(null)
const root = ref<HTMLElement | null>(null)

const items = computed(() => fileMenu(props.file))
const changed = computed<string>(() => (props.file.updated_at ? timeAgo(utcDate(props.file.updated_at)) : ''))

function refocus(): void {
  void nextTick(() => root.value?.querySelector<HTMLElement>('.p-file-row__hit')?.focus())
}

async function startRename(): Promise<void> {
  draft.value = props.file.name
  editing.value = true
  await nextTick()

  const dot = draft.value.lastIndexOf('.')

  field.value?.focus()
  field.value?.setSelectionRange(0, dot > 0 ? dot : draft.value.length)
}

async function finish(save: boolean): Promise<void> {
  if (!editing.value) {
    return
  }

  const name = draft.value.trim()

  editing.value = false

  if (save && name && name !== props.file.name) {
    await files.update(props.file.id, { name })
  }

  refocus()
}

function run(action: FileAction): void {
  if (action === 'rename') {
    void startRename()
  } else if (action === 'purge') {
    confirming.value = true
  } else {
    actions.run(action, props.file)
  }
}

function onClick(event: MouseEvent): void {
  if (event.shiftKey || event.ctrlKey || event.metaKey) {
    emit('pick', event.shiftKey ? 'range' : 'add')
  } else {
    emit('open')
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Enter') {
    event.preventDefault()
    emit('open')
  } else if (event.key === 'F2' && props.file.state !== 'trashed') {
    event.preventDefault()
    void startRename()
  } else if (event.key === 'Delete') {
    event.preventDefault()
    run(props.file.state === 'trashed' ? 'purge' : 'trash')
  }
}

function onDrag(event: DragEvent): void {
  event.dataTransfer?.setData('application/x-phantom-note', `file:${props.file.id}`)

  if (event.dataTransfer) {
    event.dataTransfer.effectAllowed = 'move'
  }
}

async function purge(): Promise<void> {
  await files.purge(actions.targets(props.file))
  confirming.value = false
}

function keep(): void {
  confirming.value = false
  refocus()
}
</script>

<template>
  <div ref="root" class="p-file-row-wrap" :class="{ 'is-tile': tile }">
    <PRowConfirm v-if="confirming" :message="t('files.row.purgeConfirm')" @keep="keep" @confirm="purge" />

    <ContextMenu v-else :modal="false">
      <ContextMenuTrigger as-child>
        <div
          class="p-file-row"
          :class="{ 'is-selected': selected, 'is-tile': tile, 'is-trashed': file.state === 'trashed' }"
          role="row"
          :aria-selected="selected"
        >
          <span role="gridcell" class="p-file-row__icon" :class="`is-${file.kind}`">
            <PIcon :name="kindIcon(file.kind)" :size="tile ? 26 : 15" class="p-file-row__type" />
            <button type="button" class="p-file-row__box" role="checkbox" tabindex="-1" :aria-checked="selected" :aria-label="t('files.row.select', { name: file.name })" @click.stop="emit('pick', $event.shiftKey ? 'range' : 'add')">
              <PIcon v-if="selected" name="check" :size="11" />
            </button>
          </span>

          <div role="gridcell" class="p-file-row__cell">
            <input
              v-if="editing"
              ref="field"
              v-model="draft"
              class="p-file-row__rename"
              maxlength="255"
              :aria-label="t('files.row.rename')"
              @keydown.enter.prevent="finish(true)"
              @keydown.esc.stop.prevent="finish(false)"
              @blur="finish(true)"
            />

            <button
              v-else
              type="button"
              class="p-file-row__hit"
              draggable="true"
              :title="file.name"
              @click="onClick"
              @keydown="onKey"
              @dragstart="onDrag"
            >
              <span class="p-file-row__name">{{ file.name }}</span>
              <PIcon v-if="file.pinned" name="star" :size="11" class="p-file-row__pin" />
              <span v-if="file.quarantined" class="p-file-row__badge is-warn" :title="t('files.row.quarantinedHint')">{{ t('files.row.quarantined') }}</span>
              <span v-if="file.actor === 'agent'" class="p-file-row__badge" :title="t('files.row.agentHint')">{{ t('files.row.agent') }}</span>
              <span v-if="file.note_id !== null" class="p-file-row__badge" :title="t('files.row.noteHint')">{{ t('files.row.note') }}</span>
            </button>
          </div>

          <span role="gridcell" class="p-file-row__kind">{{ t(`files.kind.${file.kind}`) }}</span>
          <span role="gridcell" class="p-file-row__size">{{ formatBytes(file.size) }}</span>
          <span role="gridcell" class="p-file-row__when">{{ changed }}</span>
        </div>
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="file.name" @pick="run" />
    </ContextMenu>
  </div>
</template>

<style scoped src="./file-row.css"></style>
