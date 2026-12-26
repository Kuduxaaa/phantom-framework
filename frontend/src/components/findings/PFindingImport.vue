<script setup lang="ts">
/**
 * Import findings: paste or open a JSON, CSV or SARIF file, or check a
 * project's code (a lock file, or a zip of the project, whose libraries
 * are checked for known vulnerabilities and files for secrets), choose the
 * target for rows that name none (rows can name one, or point at a URL
 * on one), preview what would be created (rows read, valid, already in
 * the workspace, skipped rows with reasons, the first rows), then import.
 * Nothing is saved until Import; targets are never created.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import type { FindingImportFormat, FindingImportResult } from '@/api/types'
import { useTargetsStore } from '@/stores/targets'
import { formatSize } from '@/utils/captureLimits'

interface Props {
  open: boolean
  source: (file: File, targetId: number, dryRun: boolean) => Promise<FindingImportResult | null>
  run:  (format: FindingImportFormat, content: string, dryRun: boolean, targetId: number | null) => Promise<FindingImportResult | null>
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean]; done: [created: number] }>()

const FORMATS: { value: FindingImportFormat; label: string }[] = [
  { value: 'sarif', label: 'SARIF' },
  { value: 'csv', label: 'CSV' },
  { value: 'json', label: 'JSON' },
  { value: 'nuclei', label: 'Nuclei' },
  { value: 'zap', label: 'ZAP' },
  { value: 'dependencies', label: 'Code' },
]

const targets = useTargetsStore()

const format = ref<FindingImportFormat>('sarif')
const content = ref<string>('')
const archive = ref<File | null>(null)
const target = ref<string>('')
const preview = ref<FindingImportResult | null>(null)
const working = ref<boolean>(false)

const packages = computed<boolean>(() => format.value === 'dependencies')
const targetOptions = computed(() => [{ value: '', label: packages.value ? 'Choose a target' : 'Only rows that name a target' }, ...targets.items.map((item) => ({ value: String(item.id), label: item.identifier }))])
const ready = computed<boolean>(() => (archive.value !== null || content.value.trim() !== '') && (!packages.value || target.value !== ''))
const fresh = computed<number>(() => (preview.value ? preview.value.valid - preview.value.existing : 0))

watch(() => props.open, (open) => {
  if (open) {
    preview.value = null
  }
})

watch([format, target], () => (preview.value = null))

/**
 * Packages name no target: the only one of the workspace is chosen.
 */
watch(packages, (chosen) => {
  if (!chosen) archive.value = null

  if (chosen && !target.value && targets.items.length === 1) {
    target.value = String(targets.items[0]!.id)
  }
})

/**
 * The format of a chosen file, from its name and first bytes.
 */
function detectFormat(name: string, head: string): FindingImportFormat {
  if (/(^package-lock\.json|^npm-shrinkwrap\.json|^requirements\.txt|\.lock)$/i.test(name)) return 'dependencies'
  if (/\.sarif(\.json)?$/i.test(name) || /"runs"\s*:/.test(head)) return 'sarif'
  if (/"template-id"\s*:/.test(head)) return 'nuclei'
  if (/"site"\s*:\s*\[/.test(head) && /"alerts"|"@name"/.test(head)) return 'zap'

  return name.toLowerCase().endsWith('.json') || name.toLowerCase().endsWith('.jsonl') ? 'json' : 'csv'
}

async function readFile(event: Event): Promise<void> {
  const file = (event.target as HTMLInputElement).files?.[0]

  if (!file) return

  if (/\.zip$/i.test(file.name)) {
    format.value = 'dependencies'
    archive.value = file
    preview.value = null

    return
  }

  archive.value = null
  content.value = await file.text()
  format.value = detectFormat(file.name, content.value.slice(0, 4000))
  preview.value = null
}

async function check(dryRun: boolean): Promise<void> {
  working.value = true

  try {
    const result = archive.value
      ? await props.source(archive.value, Number(target.value), dryRun)
      : await props.run(format.value, content.value, dryRun, target.value ? Number(target.value) : null)

    if (result && dryRun) preview.value = result

    if (result && !dryRun) {
      emit('done', result.created)
      emit('update:open', false)
      content.value = ''
      archive.value = null
      preview.value = null
    }
  } finally {
    working.value = false
  }
}
</script>

<template>
  <PComposer
    :open="open"
    title="Import findings"
    description="Results of other scanners, an export, or your project's code."
    @update:open="(value) => emit('update:open', value)"
  >
    <div class="p-finding-import">
      <div class="p-finding-import__row">
        <PSegmented v-model="format" :options="FORMATS" label="Import format" />
        <label class="p-finding-import__file">Open file…<input type="file" accept=".sarif,.json,.jsonl,.csv,.lock,.txt,.zip,application/json,text/csv" @change="readFile" /></label>
      </div>

      <label class="p-finding-import__target">
        <span>{{ packages ? 'Target' : 'Default target' }}</span>
        <PSelect v-model="target" :options="targetOptions" size="sm" />
      </label>

      <p v-if="packages" class="p-finding-import__note">A lock file, or a zip of the project: finds vulnerable libraries, secrets and, in Python, PHP, JavaScript and Java, unsafe use of input. Your code stays here; only package names and versions go to OSV.dev.</p>

      <p v-if="archive" class="p-finding-import__archive">{{ archive.name }} <small>{{ formatSize(archive.size) }}</small></p>

      <textarea v-else v-model="content" rows="10" spellcheck="false" aria-label="Import text" :placeholder="packages ? 'package-lock.json, composer.lock, poetry.lock, uv.lock, Cargo.lock or requirements.txt' : '{&quot;version&quot;: &quot;2.1.0&quot;, &quot;runs&quot;: [...]}'" @input="preview = null" />

      <div v-if="preview" class="p-finding-import__preview" role="status">
        <strong>{{ fresh }} new {{ fresh === 1 ? 'finding' : 'findings' }}</strong>
        from {{ preview.rows }} rows · {{ preview.existing }} already here
        <span v-if="preview.error_count"> · {{ preview.error_count }} skipped</span>

        <p v-for="note in preview.notes" :key="note" class="p-finding-import__note">{{ note }}</p>

        <ul v-if="preview.errors.length" class="p-finding-import__errors">
          <li v-for="item in preview.errors.slice(0, 6)" :key="`e${item.row}`">Row {{ item.row }}: {{ item.reason }}</li>
        </ul>

        <ul class="p-finding-import__rows">
          <li v-for="item in preview.preview.slice(0, 10)" :key="`p${item.row}`" :class="{ 'is-existing': item.existing }">
            <code>{{ item.severity }}</code> {{ item.title }} <small>· {{ item.target }}<template v-if="item.existing"> · already here</template></small>
          </li>
        </ul>
      </div>

      <footer>
        <PButton variant="ghost" size="sm" :disabled="!ready || working" @click="check(true)">{{ working && !preview ? 'Checking…' : 'Preview' }}</PButton>
        <PButton variant="accent" size="sm" :disabled="!preview || !fresh || working" @click="check(false)">Import {{ fresh || '' }}</PButton>
      </footer>
    </div>
  </PComposer>
</template>

<style scoped>
.p-finding-import__archive {
  margin: 0;
  padding: 14px;
  border-radius: var(--r-1);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: 13px;
}

.p-finding-import__archive small {
  color: var(--fg-faint);
}

.p-finding-import__note {
  margin: 0;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-finding-import {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.p-finding-import__row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.p-finding-import__file {
  position: relative;
  padding: 4px 10px;
  border-radius: var(--r-1);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: 12.5px;
  color: var(--fg-muted);
  cursor: pointer;
}

.p-finding-import__file input {
  position: absolute;
  inset: 0;
  opacity: 0;
  cursor: pointer;
}

.p-finding-import__target {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-finding-import textarea {
  padding: 8px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--fg);
  resize: vertical;
}

.p-finding-import textarea:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-finding-import__preview {
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-finding-import__preview strong {
  color: var(--fg);
}

.p-finding-import__preview ul {
  margin: 8px 0 0;
  padding-left: 18px;
}

.p-finding-import__errors {
  color: var(--err);
}

.p-finding-import__rows code {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
}

.p-finding-import__rows small {
  color: var(--fg-faint);
}

.p-finding-import__rows .is-existing {
  opacity: 0.6;
}

.p-finding-import footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
