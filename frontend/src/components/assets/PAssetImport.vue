<script setup lang="ts">
/**
 * Import an inventory: paste or open a CSV, JSON or OpenAPI / Swagger
 * file, preview what it names (rows read, valid, assets, how many exist
 * already, skipped rows with reasons, the first assets), then import.
 * Nothing is saved until Import; imported assets are accepted, since
 * the user brought them, and get scope from the workspace as usual.
 *
 * For GraphQL, "Ask the endpoint" sends the introspection query to the
 * endpoint URL as a recorded replay (scope and engagement rules apply)
 * and imports the schema it answers with; a server with introspection
 * off gives its reason instead.
 */

import { ref } from 'vue'
import { assetsApi } from '@/api/resources'
import { useWorkspaceStore } from '@/stores/workspace'
import PButton from '@/components/atoms/PButton.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import type { ImportFormat, ImportResult } from '@/composables/useAssetTransfer'

const props = defineProps<{
  run: (format: ImportFormat, content: string, dryRun: boolean, baseUrl: string | null) => Promise<ImportResult | null>
}>()

const emit = defineEmits<{ done: [created: number]; cancel: [] }>()

const FORMATS: { value: ImportFormat; label: string }[] = [
  { value: 'csv', label: 'CSV' },
  { value: 'json', label: 'JSON' },
  { value: 'openapi', label: 'OpenAPI' },
  { value: 'graphql', label: 'GraphQL' },
  { value: 'dns', label: 'DNS zone' },
  { value: 'nmap', label: 'nmap XML' },
]

const format = ref<ImportFormat>('csv')
const content = ref<string>('')
const baseUrl = ref<string>('')
const preview = ref<ImportResult | null>(null)
const working = ref<boolean>(false)
const asked = ref<string | null>(null)

const workspace = useWorkspaceStore()

/**
 * Ask the GraphQL endpoint for its schema and import it.
 */
async function ask(): Promise<void> {
  if (!workspace.ready || !baseUrl.value.trim()) {
    return
  }

  working.value = true
  asked.value = null

  try {
    const result = await assetsApi.introspect(baseUrl.value.trim())

    if (result.imported) {
      emit('done', result.imported.created ?? result.imported.assets)
    } else {
      asked.value = result.reason ?? 'No schema in the answer'
    }
  } catch (error) {
    asked.value = error instanceof Error ? error.message : String(error)
  } finally {
    working.value = false
  }
}

/**
 * The format of a chosen file, from its name and first bytes.
 */
function detectFormat(name: string, head: string): ImportFormat {
  if (/<nmaprun/.test(head)) return 'nmap'
  if (/"__schema"/.test(head)) return 'graphql'
  if (/\.(ya?ml)$/i.test(name) || /openapi|swagger/i.test(head.slice(0, 400))) return 'openapi'
  if (/\.(zone|db)$/i.test(name) || /^\$ORIGIN|\sIN\s+(A|AAAA|CNAME|MX|NS)\s/m.test(head)) return 'dns'

  return name.endsWith('.json') ? 'json' : 'csv'
}

async function readFile(event: Event): Promise<void> {
  const file = (event.target as HTMLInputElement).files?.[0]

  if (!file) return

  content.value = await file.text()
  format.value = detectFormat(file.name, content.value.slice(0, 4000))
  preview.value = null
}

async function check(dryRun: boolean): Promise<void> {
  working.value = true

  try {
    const result = await props.run(format.value, content.value, dryRun, baseUrl.value.trim() || null)

    if (result && dryRun) preview.value = result
    if (result && !dryRun) emit('done', result.created)
  } finally {
    working.value = false
  }
}
</script>

<template>
  <section class="p-asset-import" aria-label="Import assets" @keydown.esc="emit('cancel')">
    <div class="p-asset-import__row">
      <PSegmented v-model="format" :options="FORMATS" label="Inventory format" />
      <label class="p-asset-import__file">Open file…<input type="file" accept=".csv,.json,.yaml,.yml,.zone,.db,.txt,.xml,text/csv,application/json,text/xml" @change="readFile" /></label>
      <input v-if="format === 'openapi' || format === 'graphql'" v-model="baseUrl" type="url" :placeholder="format === 'graphql' ? 'GraphQL endpoint URL' : 'Base URL when the description has none'" aria-label="API base URL" />
      <PButton v-if="format === 'graphql'" variant="ghost" size="sm" :disabled="!baseUrl.trim() || working" title="Send the introspection query to this endpoint (recorded in history) and import the schema" @click="ask">Ask the endpoint</PButton>
    </div>

    <p v-if="asked" class="p-asset-import__asked" role="status">{{ asked }}</p>

    <textarea v-model="content" rows="8" spellcheck="false" aria-label="Inventory text" placeholder="type,value&#10;subdomain,api.example.com" @input="preview = null" />

    <div v-if="preview" class="p-asset-import__preview" role="status">
      <strong>{{ preview.assets }} assets</strong> from {{ preview.valid }} of {{ preview.rows }} rows · {{ preview.existing }} already known · {{ preview.relations }} relations
      <span v-if="preview.error_count">· {{ preview.error_count }} skipped</span>
      <ul v-if="preview.errors.length">
        <li v-for="(item, index) in preview.errors.slice(0, 5)" :key="`e${index}`">Row {{ item.row ?? "?" }}: {{ item.message }}</li>
      </ul>
      <ul>
        <li v-for="(item, index) in preview.preview.slice(0, 8)" :key="`p${index}`"><code>{{ item.type }}</code> {{ item.value }}</li>
      </ul>
    </div>

    <footer>
      <PButton variant="ghost" size="sm" @click="emit('cancel')">Cancel</PButton>
      <PButton variant="ghost" size="sm" :disabled="!content.trim() || working" @click="check(true)">Preview</PButton>
      <PButton variant="accent" size="sm" :disabled="!preview || !preview.assets || working" @click="check(false)">Import</PButton>
    </footer>
  </section>
</template>

<style scoped>
.p-asset-import {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-asset-import__row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.p-asset-import__file {
  position: relative;
  padding: 4px 10px;
  border-radius: var(--r-1);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-base);
  color: var(--fg-muted);
  cursor: pointer;
}

.p-asset-import__file input {
  position: absolute;
  inset: 0;
  opacity: 0;
  cursor: pointer;
}

.p-asset-import input[type='url'],
.p-asset-import textarea {
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-asset-import input[type='url'] {
  flex: 1;
  height: 28px;
  padding: 0 8px;
}

.p-asset-import textarea {
  padding: 8px;
  resize: vertical;
}

.p-asset-import input:focus,
.p-asset-import textarea:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-asset-import__preview {
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-asset-import__preview ul {
  margin: 6px 0 0;
  padding-left: 18px;
}

.p-asset-import__preview code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-asset-import footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.p-asset-import__asked {
  margin: 0;
  font-size: var(--t-base);
  color: var(--warn);
}
</style>
