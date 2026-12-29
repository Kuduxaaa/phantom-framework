<script setup lang="ts">
/**
 * "New signature" modal: creates a user signature from a minimal YAML
 * skeleton (one GET request to `/` with a word matcher) that is refined in
 * the source editor afterwards.
 *
 * The backend parses and validates the template; its errors are listed
 * inline. The category is stored as the first tag.
 */

import { computed, ref, watch } from 'vue'
import PComposer from './PComposer.vue'
import PFormField from '../atoms/PFormField.vue'
import PInput from '../atoms/PInput.vue'
import PSelect from '../atoms/PSelect.vue'
import PTextarea from '../atoms/PTextarea.vue'
import PButton from '../atoms/PButton.vue'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'
import type { Severity } from '@/types'

interface Props {
  open: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const templates = useTemplatesStore()

const ui = useUiStore()

const name = ref<string>('')

const id = ref<string>('')

const idEdited = ref<boolean>(false)

const severity = ref<Lowercase<Severity>>('medium')

const category = ref<string>('injection')

const tags = ref<string>('')

const description = ref<string>('')

const submitting = ref<boolean>(false)

const errors = ref<string[]>([])

const SEVERITY_OPTIONS = [
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
]

const CATEGORY_OPTIONS = [
  { value: 'injection', label: 'Injection' },
  { value: 'exposure', label: 'Exposure' },
  { value: 'authentication', label: 'Authentication' },
  { value: 'misconfiguration', label: 'Misconfiguration' },
  { value: 'redirect', label: 'Redirect' },
  { value: 'ssrf', label: 'SSRF' },
]

const canSubmit = computed<boolean>(() => name.value.trim() !== '' && id.value.trim() !== '' && !submitting.value)

watch(name, (value) => {
  if (!idEdited.value) {
    id.value = slug(value)
  }
})

watch(
  () => props.open,
  (open) => {
    if (open) {
      reset()
    }
  },
)

function slug(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^\w\s-]/g, '')
    .replace(/[\s_]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
}

function onIdInput(value: string): void {
  id.value = value
  idEdited.value = value !== ''
}

function close(): void {
  emit('update:open', false)
}

function reset(): void {
  name.value = ''
  id.value = ''
  idEdited.value = false
  severity.value = 'medium'
  category.value = 'injection'
  tags.value = ''
  description.value = ''
  errors.value = []
}

/**
 * Build the YAML skeleton. Strings are written as JSON, which is valid
 * double-quoted YAML.
 */
function skeleton(): string {
  const tagList = [category.value, ...tags.value.split(',').map((tag) => tag.trim())].filter(
    (tag, index, all) => tag !== '' && all.indexOf(tag) === index,
  )

  const lines = [
    `id: ${JSON.stringify(id.value.trim())}`,
    `name: ${JSON.stringify(name.value.trim())}`,
    'version: "1.0"',
    `severity: ${severity.value}`,
  ]

  if (description.value.trim()) {
    lines.push(`description: ${JSON.stringify(description.value.trim())}`)
  }

  lines.push(
    '',
    'tags:',
    ...tagList.map((tag) => `  - ${JSON.stringify(tag)}`),
    '',
    'requests:',
    '  - method: GET',
    '    path:',
    '      - "{{BaseURL}}/"',
    '',
    '    matchers:',
    '      - type: word',
    '        part: body',
    '        words:',
    '          - "change-me"',
    '',
  )

  return lines.join('\n')
}

async function submit(): Promise<void> {
  if (!canSubmit.value) {
    return
  }

  submitting.value = true
  errors.value = []

  try {
    const created = await templates.create(skeleton())

    ui.notify(`Created ${created.name}`)
    close()
  } catch (error) {
    const details = (error as { details?: unknown }).details

    errors.value = Array.isArray(details) && details.length
      ? details.map(String)
      : [error instanceof Error ? error.message : 'Could not create the signature']
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <PComposer
    :open="open"
    title="New signature"
    description="Starts as one GET request with a word matcher. Refine requests and matchers in the source editor afterwards."
    @update:open="(v: boolean) => emit('update:open', v)"
  >
    <div class="p-composer-row">
      <PFormField label="Name" required>
        <PInput v-model="name" placeholder="GraphQL introspection enabled" autofocus />
      </PFormField>

      <PFormField label="ID" required hint="Unique across all signatures. Generated from the name until you edit it.">
        <PInput :model-value="id" placeholder="graphql-introspection-enabled" @update:model-value="onIdInput" />
      </PFormField>
    </div>

    <div class="p-composer-row">
      <PFormField label="Severity">
        <PSelect v-model="severity" :options="SEVERITY_OPTIONS" />
      </PFormField>

      <PFormField label="Category">
        <PSelect v-model="category" :options="CATEGORY_OPTIONS" />
      </PFormField>
    </div>

    <PFormField label="Tags" hint="Comma separated. The category is added as the first tag.">
      <PInput v-model="tags" placeholder="graphql, api" />
    </PFormField>

    <PFormField label="Description">
      <PTextarea v-model="description" placeholder="What this signature detects, briefly." :rows="3" />
    </PFormField>

    <ul v-if="errors.length" class="p-new-signature__errors">
      <li v-for="(error, i) in errors" :key="i">{{ error }}</li>
    </ul>

    <template #footer>
      <PButton variant="ghost" @click="close">Cancel</PButton>
      <PButton variant="accent" :disabled="!canSubmit" @click="submit">
        {{ submitting ? 'Creating…' : 'Create signature' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-new-signature__errors {
  margin: 0;
  padding: 10px 12px 10px 28px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  line-height: 1.6;
  color: var(--err);
}
</style>
