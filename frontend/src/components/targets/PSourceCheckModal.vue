<script setup lang="ts">
/**
 * Check a project's source code for one target, from a zip (read in
 * memory, never kept, unpacked to disk or run) or from a saved Git
 * repository (cloned bare over HTTPS or SSH, one ref read with `git
 * archive`, nothing in it ever run): both reach the same pipeline, for
 * credentials, request data reaching a dangerous call in Python, PHP,
 * JavaScript or Java, and packages with known vulnerabilities in its
 * lock files. Choosing a file, or a repository and a ref, runs a dry
 * run and shows what it found; Check saves it as findings. See
 * `docs/guides/findings.md`, "Source code".
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { useGitSourceCheck } from '@/composables/useGitSourceCheck'
import { useSourceCheck } from '@/composables/useSourceCheck'
import { useUiStore } from '@/stores/ui'
import { formatBytes } from '@/utils/format'

interface Props {
  targetId: number
}

const props = defineProps<Props>()

const open = defineModel<boolean>('open', { required: true })

const ui = useUiStore()
const state = useSourceCheck(props.targetId)
const git = useGitSourceCheck(props.targetId)

const tab = ref<'zip' | 'git'>('zip')
const dragging = ref<boolean>(false)
const picker = ref<HTMLInputElement | null>(null)
const addingSource = ref<boolean>(false)
const newName = ref<string>('')
const newUrl = ref<string>('')
const newUsername = ref<string>('')
const newToken = ref<string>('')
const newPrivateKey = ref<string>('')

watch(open, (value) => {
  if (value) {
    void git.loadSources()
  } else {
    tab.value = 'zip'
    addingSource.value = false
    newName.value = newUrl.value = newUsername.value = newToken.value = newPrivateKey.value = ''
    state.reset()
    git.reset()
  }
}, { immediate: true })

function onDrop(event: DragEvent): void {
  dragging.value = false
  void state.choose(event.dataTransfer?.files[0] ?? null)
}

async function submitAddSource(): Promise<void> {
  if (!newName.value.trim() || !newUrl.value.trim()) {
    return
  }

  try {
    await git.addSource({
      name: newName.value.trim(),
      url: newUrl.value.trim(),
      username: newUsername.value.trim() || undefined,
      token: newToken.value.trim() || undefined,
      private_key: newPrivateKey.value.trim() || undefined,
    })
    addingSource.value = false
    newName.value = newUrl.value = newUsername.value = newToken.value = newPrivateKey.value = ''
  } catch (failure) {
    ui.fail(failure)
  }
}

const currentSource = computed(() => git.sources.value.find((src) => src.id === git.sourceId.value) ?? null)

async function removeCurrentSource(): Promise<void> {
  if (git.sourceId.value !== null) {
    await git.removeSource(git.sourceId.value)
  }
}

async function submit(): Promise<void> {
  const done = tab.value === 'zip' ? await state.run() : await git.run()

  if (done) {
    open.value = false
  }
}
</script>

<template>
  <PComposer
    v-model:open="open"
    title="Check source code"
    description="Secrets, unsafe use of input, and known-vulnerable packages. Read in memory or cloned bare; never unpacked to disk, kept or run, and the code never leaves this machine."
  >
    <div class="p-srcck__tabs" role="tablist" aria-label="Source">
      <button type="button" role="tab" :aria-selected="tab === 'zip'" :class="{ 'is-on': tab === 'zip' }" @click="tab = 'zip'">Zip file</button>
      <button type="button" role="tab" :aria-selected="tab === 'git'" :class="{ 'is-on': tab === 'git' }" @click="tab = 'git'">Git repository</button>
    </div>

    <template v-if="tab === 'zip'">
      <div
        class="p-srcck__drop"
        :class="{ 'is-dragging': dragging, 'has-file': state.file.value }"
        @dragover.prevent="dragging = true"
        @dragleave="dragging = false"
        @drop.prevent="onDrop"
        @click="picker?.click()"
      >
        <PIcon name="upload" :size="18" />
        <template v-if="state.file.value">
          <strong>{{ state.file.value.name }}</strong>
          <span>{{ formatBytes(state.file.value.size) }} · click to choose another</span>
        </template>
        <template v-else>
          <strong>Drop a .zip file or click to choose</strong>
          <span>A project archive, up to 30 MB</span>
        </template>
        <input ref="picker" type="file" accept=".zip,application/zip" hidden @change="state.choose(($event.target as HTMLInputElement).files?.[0] ?? null)" />
      </div>

      <div v-if="state.checking.value" class="p-srcck__loading" role="status" aria-busy="true" aria-label="Loading">
        <span class="phantom-skeleton" aria-hidden="true" />
        <span class="phantom-skeleton" aria-hidden="true" />
        <span class="phantom-skeleton" aria-hidden="true" />
      </div>

      <p v-else-if="state.error.value" class="p-srcck__error" role="alert">{{ state.error.value }}</p>

      <template v-else-if="state.preview.value">
        <ul class="p-srcck__notes">
          <li v-for="(note, index) in state.preview.value.notes" :key="index">{{ note }}</li>
        </ul>

        <ul v-if="state.preview.value.fresh.length" class="p-srcck__rows">
          <li v-for="row in state.preview.value.fresh" :key="row.row">
            <span class="p-srcck__sev" :data-sev="row.severity">{{ row.severity }}</span>
            <span>{{ row.title }}</span>
            <small>{{ row.target }}</small>
          </li>
        </ul>
        <p v-else class="p-srcck__empty">Nothing worth reporting was found.</p>
      </template>
    </template>

    <template v-else>
      <div class="p-srcck__field">
        <label for="p-srcck-repo">Repository</label>
        <div class="p-srcck__source-row">
          <select id="p-srcck-repo" v-model.number="git.sourceId.value" :disabled="git.loadingSources.value || !git.sources.value.length" @change="git.inspect()">
            <option v-if="!git.sources.value.length" :value="null">No repositories saved</option>
            <option v-for="src in git.sources.value" :key="src.id" :value="src.id">{{ src.name }}{{ src.auth ? ' (private)' : '' }}</option>
          </select>
          <PButton variant="ghost" size="sm" @click="addingSource = !addingSource">
            <template #icon><PIcon name="plus" :size="14" /></template>
            Add
          </PButton>
          <PButton v-if="git.sourceId.value !== null" variant="ghost" size="sm" title="Forget this repository" aria-label="Forget this repository" @click="removeCurrentSource">
            <template #icon><PIcon name="trash" :size="14" /></template>
          </PButton>
        </div>
        <p v-if="currentSource?.host_key_fingerprint" class="p-srcck__fingerprint">SSH host key pinned: <code>{{ currentSource.host_key_fingerprint }}</code></p>
      </div>

      <form v-if="addingSource" class="p-srcck__add-source" @submit.prevent="submitAddSource">
        <input v-model="newName" type="text" placeholder="Name" aria-label="Repository name" maxlength="120" required />
        <input v-model="newUrl" type="text" placeholder="https://github.com/org/repo.git or git@github.com:org/repo.git" aria-label="Repository HTTPS or SSH URL" required />
        <p class="p-srcck__add-hint">For an HTTPS repository:</p>
        <input v-model="newUsername" type="text" placeholder="Username (optional, for a private repository)" aria-label="Username" />
        <input v-model="newToken" type="password" placeholder="Token or password (optional)" aria-label="Token or password" />
        <p class="p-srcck__add-hint">For an SSH repository, instead:</p>
        <textarea v-model="newPrivateKey" rows="3" placeholder="Private key (optional, for a private repository)" aria-label="SSH private key"></textarea>
        <p class="p-srcck__add-hint">Over SSH, the host's key is pinned the first time this repository is checked, and checked again every time after.</p>
        <PButton type="submit" variant="accent" size="sm" :disabled="!newName.trim() || !newUrl.trim()">Save</PButton>
      </form>

      <div v-if="git.sources.value.length" class="p-srcck__field">
        <label for="p-srcck-ref">Branch, tag or commit</label>
        <input id="p-srcck-ref" v-model="git.branch.value" type="text" placeholder="main" @keyup.enter="git.inspect()" @blur="git.inspect()" />
      </div>

      <div v-if="git.checking.value" class="p-srcck__loading" role="status" aria-busy="true" aria-label="Loading">
        <span class="phantom-skeleton" aria-hidden="true" />
        <span class="phantom-skeleton" aria-hidden="true" />
        <span class="phantom-skeleton" aria-hidden="true" />
      </div>

      <p v-else-if="git.error.value" class="p-srcck__error" role="alert">{{ git.error.value }}</p>

      <template v-else-if="git.preview.value">
        <ul class="p-srcck__notes">
          <li v-for="(note, index) in git.preview.value.notes" :key="index">{{ note }}</li>
        </ul>

        <ul v-if="git.preview.value.fresh.length" class="p-srcck__rows">
          <li v-for="row in git.preview.value.fresh" :key="row.row">
            <span class="p-srcck__sev" :data-sev="row.severity">{{ row.severity }}</span>
            <span>{{ row.title }}</span>
            <small>{{ row.target }}</small>
          </li>
        </ul>
        <p v-else class="p-srcck__empty">Nothing worth reporting was found.</p>
      </template>
    </template>

    <template #footer>
      <PButton variant="ghost" @click="open = false">Cancel</PButton>
      <PButton
        v-if="tab === 'zip'"
        variant="accent"
        :disabled="!state.preview.value || state.importing.value"
        @click="submit"
      >
        {{ state.importing.value ? 'Checking…' : state.preview.value && state.preview.value.fresh.length ? `Check ${state.preview.value.fresh.length.toLocaleString()}` : 'Check' }}
      </PButton>
      <PButton v-else variant="accent" :disabled="!git.preview.value || git.importing.value" @click="submit">
        {{ git.importing.value ? 'Checking…' : git.preview.value && git.preview.value.fresh.length ? `Check ${git.preview.value.fresh.length.toLocaleString()}` : 'Check' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-srcck__tabs {
  display: inline-flex;
  gap: 2px;
  margin-bottom: 12px;
  padding: 3px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
}

.p-srcck__tabs button {
  height: 26px;
  padding: 0 14px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-srcck__tabs button.is-on {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-srcck__field {
  display: grid;
  gap: 5px;
  margin-top: 10px;
}

.p-srcck__field:first-of-type {
  margin-top: 0;
}

.p-srcck__field label {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-faint);
}

.p-srcck__field input,
.p-srcck__field select {
  width: 100%;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  color: var(--fg);
  font-size: var(--t-base);
}

.p-srcck__field input:focus,
.p-srcck__field select:focus {
  outline: none;
  box-shadow: inset 0 0 0 1px var(--focus), 0 0 0 3px var(--fill-2);
}

.p-srcck__source-row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-srcck__source-row select {
  flex: 1;
}

.p-srcck__add-source {
  display: grid;
  gap: 6px;
  margin-top: 8px;
  padding: 10px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-srcck__add-source input,
.p-srcck__add-source textarea {
  padding: 0 10px;
  border-radius: var(--r-2);
  background: var(--surface-2);
  color: var(--fg);
  font-size: var(--t-base);
  font-family: inherit;
}

.p-srcck__add-source input {
  height: 30px;
}

.p-srcck__add-source textarea {
  padding-top: 7px;
  padding-bottom: 7px;
  resize: vertical;
}

.p-srcck__add-source input:focus,
.p-srcck__add-source textarea:focus {
  outline: none;
  box-shadow: inset 0 0 0 1px var(--focus), 0 0 0 3px var(--fill-2);
}

.p-srcck__add-source button {
  justify-self: start;
}

.p-srcck__add-hint {
  margin: 2px 0 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-srcck__fingerprint {
  margin: 6px 0 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-srcck__fingerprint code {
  font-size: var(--t-xs);
}

.p-srcck__drop {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 28px 16px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  color: var(--fg-faint);
  cursor: pointer;
  text-align: center;
  transition:
    box-shadow var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-srcck__drop:hover {
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-srcck__drop.is-dragging {
  box-shadow: inset 0 0 0 1px var(--accent);
}

.p-srcck__drop strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-srcck__drop span {
  font-size: var(--t-sm);
}

.p-srcck__loading {
  display: grid;
  gap: 8px;
  margin-top: 10px;
}

.p-srcck__loading span {
  height: 28px;
  border-radius: var(--r-2);
}

.p-srcck__error {
  margin: 10px 0 0;
  padding: 10px 12px;
  border-radius: var(--r-3);
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

.p-srcck__notes {
  display: grid;
  gap: 4px;
  margin: 10px 0 0;
  padding: 0;
  list-style: none;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-srcck__rows {
  display: grid;
  gap: 2px;
  margin: 10px 0 0;
  padding: 0;
  list-style: none;
  max-height: 220px;
  overflow: auto;
}

.p-srcck__rows li {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
}

.p-srcck__rows li:hover {
  background: var(--hover);
}

.p-srcck__rows li > span:nth-child(2) {
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--fg);
}

.p-srcck__rows small {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-srcck__sev {
  flex-shrink: 0;
  padding: 1px 7px;
  border-radius: var(--r-1);
  font-size: var(--t-xs);
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.02em;
  background: var(--hover);
  color: var(--fg-faint);
}

.p-srcck__sev[data-sev='critical'],
.p-srcck__sev[data-sev='high'] {
  color: var(--err);
  background: color-mix(in srgb, var(--err) 14%, transparent);
}

.p-srcck__sev[data-sev='medium'] {
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 14%, transparent);
}

.p-srcck__empty {
  margin: 10px 0 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
