<script setup lang="ts">
/**
 * The open file, in the middle of the page: back to where it was opened
 * from, its name with one line about it, and the viewer its type calls
 * for (Markdown read as a page or edited as source, text in place,
 * images and PDF from the sandboxed content route, a hex view for the
 * rest). A research note opens in Notes. Details slide in on the right
 * when asked for. Every action is on the ⋯ menu; rename (or double click
 * the name) and a final delete happen in place. Escape goes back.
 */

import { computed, nextTick, ref } from 'vue'
import { useLocalStorage, useMediaQuery } from '@vueuse/core'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { DropdownMenu, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { ResearchFile } from '@/api/fileTypes'
import { useFileActions } from '@/composables/useFileActions'
import { t } from '@/i18n'
import { timeAgo } from '@/i18n/format'
import { useFilesStore } from '@/stores/files'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { formatBytes } from '@/utils/format'
import { contentUrl, utcDate, viewerFor } from '@/utils/files/kinds'
import { fileMenu, type FileAction } from '@/utils/menus/file'
import { folderPath } from '@/utils/notes/folders'
import PFileHexView from './PFileHexView.vue'
import PFileInspector from './PFileInspector.vue'
import PFileMarkdownView from './PFileMarkdownView.vue'
import PFileTextView from './PFileTextView.vue'

interface Props {
  file: ResearchFile
}

const props = defineProps<Props>()

const files = useFilesStore()
const folders = useNoteFoldersStore()
const actions = useFileActions()

const viewer = computed(() => viewerFor(props.file))
const inline = computed<string>(() => contentUrl(props.file.id, true) + `&v=${props.file.version}`)
const items = computed(() => fileMenu(props.file).filter((item) => item.id !== 'open'))
const back = computed<string>(() => (typeof files.place === 'number'
  ? folderPath(folders.folders, files.place)
  : t(`files.place.${files.place}`)))

const narrow = useMediaQuery('(max-width: 899.98px)')
const docked = useLocalStorage<boolean>('phantom.files.details', false)
const sheet = ref<boolean>(false)

/**
 * Whether the details show: remembered beside the file, but closed at
 * first on a small screen, where they cover it.
 */
const details = computed<boolean>({
  get: () => (narrow.value ? sheet.value : docked.value),
  set: (shown) => {
    if (narrow.value) {
      sheet.value = shown
    } else {
      docked.value = shown
    }
  },
})

const source = ref<boolean>(false)

/**
 * The line under the name: type, size, when it changed, and its state
 * when it is not an ordinary file.
 */
const facts = computed<string>(() => [
  t(`files.kind.${props.file.kind}`),
  formatBytes(props.file.size),
  props.file.updated_at ? timeAgo(utcDate(props.file.updated_at)) : '',
  props.file.state === 'active' ? '' : t(`files.state.${props.file.state}`),
].filter(Boolean).join(' · '))

const editing = ref<boolean>(false)
const purging = ref<boolean>(false)
const draft = ref<string>('')
const field = ref<HTMLInputElement | null>(null)

async function startRename(): Promise<void> {
  draft.value = props.file.name
  editing.value = true
  await nextTick()
  field.value?.select()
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
}

async function purge(): Promise<void> {
  purging.value = false
  await files.purge([props.file.id])
}

/**
 * Escape goes back to the list, except from a field, where it belongs to the field.
 */
function leave(event: KeyboardEvent): void {
  const target = event.target as HTMLElement

  if (!['TEXTAREA', 'INPUT'].includes(target.tagName)) {
    void files.open(null)
  }
}

function run(action: FileAction): void {
  if (action === 'rename') {
    void startRename()
  } else if (action === 'purge') {
    purging.value = true
  } else {
    actions.run(action, props.file)
  }
}
</script>

<template>
  <div class="p-file-open" @keydown.esc="leave">
    <header class="p-file-open__bar">
      <button type="button" class="p-file-open__back" @click="files.open(null)"><PIcon name="chevron-left" :size="15" />{{ back }}</button>
      <span />

      <template v-if="purging">
        <span class="p-file-open__ask" role="alert">{{ t('files.row.purgeConfirm') }}</span>
        <PButton variant="ghost" size="md" @click="purging = false">{{ t('files.browser.keep') }}</PButton>
        <PButton variant="primary" size="md" @click="purge">{{ t('menus.file.purge') }}</PButton>
      </template>

      <template v-else>
        <button v-if="viewer === 'markdown'" type="button" class="p-file-open__text" :aria-pressed="source" @click="source = !source">{{ source ? t('files.open.read') : t('files.open.source') }}</button>
        <button type="button" class="p-file-open__icon" :class="{ 'is-on': details }" :aria-pressed="details" :aria-label="t('files.inspector.details')" :title="t('files.inspector.details')" @click="details = !details">
          <PIcon name="inspector" :size="16" />
        </button>

        <DropdownMenu>
          <DropdownMenuTrigger as-child>
            <button type="button" class="p-file-open__icon" :aria-label="t('files.open.more')" :title="t('files.open.more')"><PIcon name="more" :size="16" /></button>
          </DropdownMenuTrigger>
          <PObjectMenu variant="dropdown" :items="items" @pick="run" />
        </DropdownMenu>

        <PButton v-if="file.note_id !== null" variant="secondary" size="md" @click="actions.run('notes', file)">{{ t('menus.file.openInNotes') }}</PButton>
        <PButton v-else-if="file.state !== 'trashed'" variant="secondary" size="md" @click="actions.run('attach', file)">{{ t('files.open.ask') }}</PButton>
      </template>
    </header>

    <div class="p-file-open__body">
      <div class="p-file-open__page" :class="{ 'is-prose': viewer === 'markdown' && !source }">
        <div class="p-file-open__title">
          <input
            v-if="editing"
            ref="field"
            v-model="draft"
            maxlength="255"
            :aria-label="t('files.row.rename')"
            @keydown.enter.prevent="finish(true)"
            @keydown.esc.stop.prevent="finish(false)"
            @blur="finish(true)"
          />
          <h1 v-else :title="file.name" @dblclick="file.state !== 'trashed' && startRename()">{{ file.name }}</h1>
          <p>
            {{ facts }}
            <span v-if="file.quarantined" class="is-warn" :title="t('files.row.quarantinedHint')">{{ t('files.row.quarantined') }}</span>
          </p>
        </div>

        <PFileMarkdownView v-if="viewer === 'markdown' && !source" :file="file" />
        <PFileTextView v-else-if="viewer === 'text' || viewer === 'markdown'" :file="file" />
        <div v-else-if="viewer === 'image'" class="p-file-open__image"><img :src="inline" :alt="file.name" /></div>
        <iframe v-else-if="viewer === 'pdf'" class="p-file-open__pdf" :src="inline" :title="file.name" referrerpolicy="no-referrer" />
        <PFileHexView v-else :file="file" />
      </div>

      <PFileInspector v-if="details" :file="file" @close="details = false" />
    </div>
  </div>
</template>

<style scoped>
.p-file-open {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}

.p-file-open__bar {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 4px;
  min-height: 56px;
  padding: 10px 16px 10px 14px;
}

.p-file-open__bar > span:first-of-type {
  flex: 1;
}

.p-file-open__back,
.p-file-open__text,
.p-file-open__icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
  min-width: 32px;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  white-space: nowrap;
  color: var(--fg-subtle);
}

.p-file-open__back {
  min-width: 0;
  padding-left: 6px;
}

.p-file-open__icon {
  padding: 0;
}

.p-file-open__icon:last-of-type {
  margin-right: 6px;
}

.p-file-open__back:hover,
.p-file-open__text:hover,
.p-file-open__icon:hover,
.p-file-open__icon[data-state='open'],
.p-file-open__icon.is-on {
  color: var(--fg);
  background: var(--hover);
}

.p-file-open__back:focus-visible,
.p-file-open__text:focus-visible,
.p-file-open__icon:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-file-open__ask {
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-file-open__body {
  display: flex;
  flex: 1;
  min-height: 0;
}

.p-file-open__page {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-width: 0;
  min-height: 0;
  padding: 12px 40px 24px;
}

.p-file-open__page.is-prose {
  overflow: auto;
}

.p-file-open__page.is-prose > * {
  width: 100%;
  max-width: 720px;
  margin-inline: auto;
}

.p-file-open__title {
  margin-bottom: 20px;
}

.p-file-open__title h1,
.p-file-open__title input {
  width: 100%;
  margin: 0;
  padding: 0;
  border: 0;
  outline: none;
  background: transparent;
  font-family: var(--font-display);
  font-size: var(--t-3xl);
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.3;
  color: var(--fg);
}

.p-file-open__title h1 {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-file-open__title input {
  box-shadow: 0 1px 0 var(--focus);
}

.p-file-open__title p {
  margin: 4px 0 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-file-open__title .is-warn {
  margin-left: 8px;
  color: var(--warn);
}

.p-file-open__image {
  flex: 1;
  display: grid;
  place-items: center;
  min-height: 0;
  padding: 16px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: auto;
}

.p-file-open__image img {
  max-width: 100%;
  max-height: 100%;
  object-fit: contain;
}

.p-file-open__pdf {
  flex: 1;
  width: 100%;
  border: 0;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

@media (max-width: 639.98px) {
  .p-file-open__bar {
    padding: 6px 8px;
  }

  .p-file-open__page {
    padding: 8px 16px 16px;
  }

  .p-file-open__title h1,
  .p-file-open__title input {
    font-size: var(--t-2xl);
  }
}
</style>
