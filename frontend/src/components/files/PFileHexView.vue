<script setup lang="ts">
/**
 * A bounded hex view of a file that is not text: offset, bytes and the
 * printable characters, from the preview route (its first 64 KiB). It
 * never interprets the bytes; the full file is a download.
 */

import { computed, ref, watch } from 'vue'
import { filesApi } from '@/api/resources'
import type { FilePreview, VaultFile } from '@/api/fileTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { formatBytes } from '@/utils/format'
import { fromBase64, hexRows } from '@/utils/files/kinds'

interface Props {
  file: VaultFile
}

const props = defineProps<Props>()

const ui = useUiStore()

const preview = ref<FilePreview | null>(null)

const rows = computed(() => (preview.value?.data ? hexRows(fromBase64(preview.value.data), preview.value.offset) : []))

async function load(): Promise<void> {
  preview.value = null

  try {
    preview.value = await filesApi.preview(props.file.vault_id, props.file.id)
  } catch (error) {
    ui.fail(error)
  }
}

watch(() => [props.file.id, props.file.version], () => void load(), { immediate: true })
</script>

<template>
  <div class="p-file-hex">
    <p class="p-file-hex__note">
      <template v-if="file.quarantined">{{ t('files.hex.quarantined') }} </template>
      <template v-if="preview?.truncated">{{ t('files.hex.truncated', { shown: formatBytes(preview.length), size: formatBytes(file.size) }) }}</template>
      <template v-else-if="preview">{{ t('files.hex.whole', { size: formatBytes(file.size) }) }}</template>
    </p>

    <div v-if="preview" class="p-file-hex__body" role="table" :aria-label="t('files.hex.label')">
      <div v-for="row in rows" :key="row.offset" class="p-file-hex__row" role="row">
        <span class="p-file-hex__offset">{{ row.offset }}</span>
        <span class="p-file-hex__bytes">{{ row.hex }}</span>
        <span class="p-file-hex__ascii">{{ row.ascii }}</span>
      </div>
      <p v-if="!rows.length && preview.text" class="p-file-hex__text">{{ preview.text }}</p>
    </div>

    <div v-else class="p-file-hex__loading phantom-skeleton" role="status" aria-busy="true" />
  </div>
</template>

<style scoped>
.p-file-hex {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}

.p-file-hex__note {
  margin: 0;
  padding: 0 4px 8px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-file-hex__body {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.65;
}

.p-file-hex__row {
  display: flex;
  gap: 18px;
  white-space: pre;
}

.p-file-hex__offset {
  color: var(--fg-faint);
}

.p-file-hex__bytes {
  min-width: 47ch;
  color: var(--fg);
}

.p-file-hex__ascii {
  color: var(--fg-muted);
}

.p-file-hex__text {
  margin: 0;
  white-space: pre-wrap;
}

.p-file-hex__loading {
  flex: 1;
  border-radius: var(--r-3);
}
</style>
