<script setup lang="ts">
/**
 * A text file, wrapped or with line numbers. An editable file is
 * edited in place: Ctrl+S, or leaving the file, saves a new revision against the version
 * that was loaded, so a save after someone else's (another window, an
 * agent) is refused and offers to load theirs. A file too long to load
 * at once is shown read-only, with its size.
 */

import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useLocalStorage } from '@vueuse/core'
import PButton from '@/components/atoms/PButton.vue'
import { ApiError } from '@/api/http'
import { filesApi } from '@/api/resources'
import type { FileText, VaultFile } from '@/api/fileTypes'
import { t, tn } from '@/i18n'
import { useFilesStore } from '@/stores/files'
import { useUiStore } from '@/stores/ui'

interface Props {
  file: VaultFile
}

const props = defineProps<Props>()

const files = useFilesStore()
const ui = useUiStore()

const loaded = ref<FileText | null>(null)
const draft = ref<string>('')
const wrap = useLocalStorage<boolean>('phantom.files.wrap', true)
const saving = ref<boolean>(false)
const conflict = ref<boolean>(false)
const gutter = ref<HTMLElement | null>(null)

let left = false

const editable = computed<boolean>(() => props.file.editable && !!loaded.value && !loaded.value.truncated && props.file.state !== 'trashed')
const dirty = computed<boolean>(() => !!loaded.value && draft.value !== loaded.value.text)
const lines = computed<number>(() => draft.value.split('\n').length)

async function load(): Promise<void> {
  conflict.value = false

  try {
    loaded.value = await filesApi.text(props.file.vault_id, props.file.id)
    draft.value = loaded.value.text
  } catch (error) {
    ui.fail(error)
  }
}

async function save(): Promise<void> {
  if (!editable.value || !dirty.value || saving.value || !loaded.value) {
    return
  }

  saving.value = true

  try {
    const file = await filesApi.saveText(props.file.vault_id, props.file.id, draft.value, loaded.value.version)

    loaded.value = { ...loaded.value, text: draft.value, version: file.version, revision: file.revision }
    files.replace(file)
    ui.notify(t('files.text.saved', { revision: file.revision }))
  } catch (error) {
    if (error instanceof ApiError && error.status === 409 && !left) {
      conflict.value = true
    } else {
      ui.fail(error)
    }
  } finally {
    saving.value = false
  }
}

function onKey(event: KeyboardEvent): void {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
    event.preventDefault()
    void save()
  } else if (event.key === 'Tab' && editable.value) {
    event.preventDefault()

    const area = event.target as HTMLTextAreaElement
    const { selectionStart, selectionEnd, value } = area

    draft.value = `${value.slice(0, selectionStart)}  ${value.slice(selectionEnd)}`
    requestAnimationFrame(() => {
      area.selectionStart = area.selectionEnd = selectionStart + 2
    })
  }
}

function syncScroll(event: Event): void {
  if (gutter.value) {
    gutter.value.scrollTop = (event.target as HTMLElement).scrollTop
  }
}

watch(() => props.file.id, () => void load(), { immediate: true })

watch(() => props.file.version, (version) => {
  if (loaded.value && version !== loaded.value.version && !dirty.value) {
    void load()
  }
})

onBeforeUnmount(() => {
  left = true

  if (!conflict.value) {
    void save()
  }
})

defineExpose({ dirty })
</script>

<template>
  <div class="p-file-text">
    <div v-if="loaded" class="p-file-text__body" :class="{ 'is-wrap': wrap }">
      <div v-if="!wrap" ref="gutter" class="p-file-text__gutter" aria-hidden="true">
        <span v-for="line in lines" :key="line">{{ line }}</span>
      </div>
      <textarea
        v-model="draft"
        class="p-file-text__area"
        :readonly="!editable"
        spellcheck="false"
        :wrap="wrap ? 'soft' : 'off'"
        :aria-label="file.name"
        @keydown="onKey"
        @scroll="syncScroll"
      />
    </div>

    <div v-if="loaded" class="p-file-text__foot">
      <span>
        {{ tn('files.text.lines', lines) }}<template v-if="loaded.truncated"> · {{ t('files.text.truncated') }}</template><template v-else-if="!editable"> · {{ t('files.text.readOnly') }}</template>
      </span>
      <button type="button" :aria-pressed="wrap" @click="wrap = !wrap">{{ wrap ? t('files.text.noWrap') : t('files.text.wrap') }}</button>

      <span v-if="conflict" class="p-file-text__conflict" role="alert">
        {{ t('files.text.conflict') }}
        <PButton variant="secondary" size="sm" @click="load">{{ t('files.text.loadTheirs') }}</PButton>
      </span>

      <span v-if="editable && (dirty || saving)" class="p-file-text__tools">
        <PButton variant="ghost" size="sm" @click="draft = loaded!.text">{{ t('files.text.revert') }}</PButton>
        <PButton variant="primary" size="sm" :disabled="saving" @click="save">{{ saving ? t('files.text.saving') : t('files.text.save') }}</PButton>
      </span>
    </div>

    <div v-else class="p-file-text__loading phantom-skeleton" role="status" aria-busy="true" />
  </div>
</template>

<style scoped>
.p-file-text {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}

.p-file-text__foot {
  display: flex;
  align-items: center;
  gap: 16px;
  min-height: 40px;
  padding-top: 8px;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-file-text__foot button:not([class]) {
  color: var(--fg-subtle);
}

.p-file-text__foot button:not([class]):hover {
  color: var(--fg);
}

.p-file-text__conflict {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  color: var(--warn);
}

.p-file-text__tools {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-left: auto;
}

.p-file-text__body {
  display: flex;
  flex: 1;
  min-height: 0;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
}

.p-file-text__gutter {
  display: flex;
  flex-direction: column;
  flex-shrink: 0;
  padding: 16px 0 16px 18px;
  overflow: hidden;
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 1.65;
  text-align: right;
  color: var(--fg-faint);
  user-select: none;
}

.p-file-text__area {
  flex: 1;
  min-width: 0;
  padding: 16px 20px;
  border: 0;
  outline: none;
  resize: none;
  background: transparent;
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 1.65;
  color: var(--fg);
  tab-size: 2;
  white-space: pre;
}

.is-wrap .p-file-text__area {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.p-file-text__loading {
  flex: 1;
  border-radius: var(--r-3);
}
</style>
