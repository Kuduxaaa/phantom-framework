<script setup lang="ts">
/**
 * Files: the workspace's file workspace. The sidebar holds the places and
 * the folder tree Notes shares; the main panel lists the place shown or
 * the open file with its viewer and inspector. Upload takes several
 * files at once (or a drop onto the list); New names a text file in
 * place. `?file=<id>` opens a file, so links from elsewhere land on it.
 */

import { nextTick, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PFileBrowser from '@/components/files/PFileBrowser.vue'
import PFileOpen from '@/components/files/PFileOpen.vue'
import PFileSidebar from '@/components/files/PFileSidebar.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import { t } from '@/i18n'
import { useFilesStore } from '@/stores/files'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { useWorkspaceStore } from '@/stores/workspace'

const files = useFilesStore()
const folders = useNoteFoldersStore()
const workspace = useWorkspaceStore()
const route = useRoute()
const router = useRouter()

const picker = ref<HTMLInputElement | null>(null)
const naming = ref<boolean>(false)
const name = ref<string>('')
const field = ref<HTMLInputElement | null>(null)

function upload(): void {
  picker.value?.click()
}

function picked(event: Event): void {
  const input = event.target as HTMLInputElement
  const chosen = [...(input.files ?? [])]

  if (chosen.length) {
    void files.upload(chosen)
  }

  input.value = ''
}

async function startCreate(): Promise<void> {
  void files.open(null)
  name.value = 'untitled.txt'
  naming.value = true
  await nextTick()
  field.value?.focus()
  field.value?.setSelectionRange(0, name.value.lastIndexOf('.'))
}

async function create(): Promise<void> {
  if (!naming.value) {
    return
  }

  const value = name.value.trim()

  naming.value = false

  if (value) {
    const file = await files.create(value)

    if (file) {
      void files.open(file.id)
    }
  }
}

/**
 * Show what the address names: a file, or the list, so the browser's
 * Back returns from a file to where it was opened from.
 */
function openLinked(): void {
  const id = Number(route.query.file)
  const next = Number.isInteger(id) && id > 0 ? id : null

  if (route.name === 'files' && workspace.ready && next !== files.activeId) {
    void files.open(next)
  }
}

onMounted(() => {
  void files.load()
  void folders.load()
  openLinked()
})

watch([() => route.query.file, () => workspace.ready], openLinked)

watch(() => files.activeId, (id) => {
  const current = route.query.file ? Number(route.query.file) : null

  if (id !== current && route.name === 'files') {
    const { file: _file, ...query } = route.query

    void router.push({ query: id === null ? query : { ...query, file: String(id) } })
  }
})
</script>

<template>
  <PFileSidebar />

  <PMainPanel>
    <input ref="picker" type="file" multiple hidden @change="picked" />

    <PEmptyTorii v-if="!workspace.ready" :title="t('files.empty.noWorkspace')" :hint="t('files.empty.noWorkspaceHint')" />

    <template v-else>
      <div v-if="naming" class="p-files__naming">
        <label for="p-files-new">{{ t('files.create.label') }}</label>
        <input
          id="p-files-new"
          ref="field"
          v-model="name"
          maxlength="255"
          @keydown.enter.prevent="create"
          @keydown.esc.stop.prevent="naming = false"
          @blur="create"
        />
        <span>{{ t('files.create.hint') }}</span>
      </div>

      <PFileOpen v-if="files.active" :key="files.active.id" :file="files.active" />
      <PFileBrowser v-else @upload="upload" @create="startCreate" />
    </template>
  </PMainPanel>
</template>

<style scoped>
.p-files__naming {
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 16px 40px 0;
  padding: 10px 12px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-files__naming input {
  flex: 1;
  max-width: 360px;
  height: 28px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg);
  box-shadow: inset 0 0 0 1px var(--focus);
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-files__naming span {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
