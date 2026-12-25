<script setup lang="ts">
/**
 * "Record finding" modal — logs a manually found issue through the findings store.
 *
 * Opens the new finding in the inspector once the backend accepts it.
 * Backend errors are shown inline. Two-way bound via `v-model:open`.
 */
import { computed, ref, watch } from 'vue'
import PComposer from './PComposer.vue'
import PFormField from '../atoms/PFormField.vue'
import PInput from '../atoms/PInput.vue'
import PSelect from '../atoms/PSelect.vue'
import PTextarea from '../atoms/PTextarea.vue'
import PButton from '../atoms/PButton.vue'
import { useFindingsStore } from '@/stores/findings'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { Severity, Target } from '@/types'
import { hostOfUrl } from '@/utils/scanForm'
import { onTarget } from '@/utils/targetSurface'

interface Props {
  open:      boolean
  targetId?: number
  prefill?:  Partial<Record<'title' | 'affectedUrl' | 'description' | 'poc', string>>
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const findings = useFindingsStore()
const targets = useTargetsStore()
const ui = useUiStore()

const targetId = ref<string>('')
const title = ref<string>('')
const severity = ref<Severity>('MEDIUM')
const affectedUrl = ref<string>('')
const description = ref<string>('')
const poc = ref<string>('')
const error = ref<string>('')
const submitting = ref<boolean>(false)

const SEVERITY_OPTIONS = [
  { value: 'CRITICAL', label: 'Critical' },
  { value: 'HIGH', label: 'High' },
  { value: 'MEDIUM', label: 'Medium' },
  { value: 'LOW', label: 'Low' },
  { value: 'INFO', label: 'Info' },
]

const targetOptions = computed(() =>
  targets.items.map((t) => ({ value: String(t.id), label: t.identifier })),
)

const target = computed<Target | undefined>(() => targets.items.find((t) => String(t.id) === targetId.value))

/**
 * Said before saving when the address is on another host than the target:
 * the report names that address, and its host joins Discovered.
 */
const elsewhere = computed<string | undefined>(() => {
  const host = hostOfUrl(affectedUrl.value)

  return target.value && host && !onTarget(host, target.value.identifier) ? `${host} is not the target ${target.value.identifier}. Check the address, or choose the target it belongs to.` : undefined
})

const canSubmit = computed<boolean>(() => !!target.value && title.value.trim() !== '' && !submitting.value)

/**
 * Restore defaults, preselect the requested (or active) target and apply
 * any prefill (from an Intruder result, for example).
 */
function reset(): void {
  const preferred = targets.byId(props.targetId ?? -1) ?? targets.active ?? targets.items[0]

  targetId.value = preferred ? String(preferred.id) : ''
  severity.value = 'MEDIUM'
  error.value = ''
  title.value = props.prefill?.title ?? ''
  affectedUrl.value = props.prefill?.affectedUrl ?? ''
  description.value = props.prefill?.description ?? ''
  poc.value = props.prefill?.poc ?? ''
}

watch(
  () => props.open,
  (open) => {
    if (open) {
      reset()
    }
  },
  { immediate: true },
)

watch(
  () => targets.items.length,
  () => {
    if (!target.value && targets.items[0]) {
      targetId.value = String(targets.items[0].id)
    }
  },
)

function close(): void {
  emit('update:open', false)
}

const descriptionHint = computed<string>(() => {
  const reference = description.value.match(/\[\[flow:\d+\]\]/)?.[0]

  return reference ? `What the issue is and why it matters. ${reference} becomes a link to the captured request.` : 'What the issue is and why it matters.'
})

function optional(value: string): string | null {
  return value.trim() || null
}

async function submit(): Promise<void> {
  if (!canSubmit.value || !target.value) {
    return
  }

  submitting.value = true
  error.value = ''

  try {
    const finding = await findings.create({
      target_id: target.value.id,
      title: title.value.trim(),
      severity: severity.value,
      affected_url: optional(affectedUrl.value),
      description: optional(description.value),
      poc: optional(poc.value),
    })

    findings.inspect(finding.id)
    ui.notify('Finding recorded')
    close()
  } catch (failure) {
    error.value = failure instanceof Error ? failure.message : 'Could not record the finding'
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <PComposer
    :open="open"
    title="Record finding"
    description="Log an issue you found by hand. It joins the triage queue next to scan results."
    @update:open="(v: boolean) => emit('update:open', v)"
  >
    <PFormField label="Title" required>
      <PInput v-model="title" placeholder="Stored XSS in profile bio" autofocus />
    </PFormField>

    <div class="p-composer-row p-composer-row--wide-first">
      <PFormField
        label="Target"
        required
        :hint="targets.items.length ? undefined : 'Add a target here first.'"
      >
        <PSelect v-model="targetId" :options="targetOptions" :disabled="!targets.items.length" />
      </PFormField>

      <PFormField label="Severity">
        <PSelect v-model="severity" :options="SEVERITY_OPTIONS" />
      </PFormField>
    </div>

    <PFormField label="Affected URL" :problem="elsewhere">
      <PInput v-model="affectedUrl" placeholder="https://api.example.com/v2/users" mono type="url" />
    </PFormField>

    <PFormField label="Description" :hint="descriptionHint">
      <PTextarea v-model="description" :rows="3" />
    </PFormField>

    <PFormField label="Proof of concept" hint="Optional. Request, payload, or steps to reproduce.">
      <PTextarea v-model="poc" :rows="4" mono />
    </PFormField>

    <p v-if="error" class="p-new-finding__error">{{ error }}</p>

    <template #footer>
      <PButton variant="ghost" @click="close">Cancel</PButton>
      <PButton variant="accent" :disabled="!canSubmit" @click="submit">
        {{ submitting ? 'Recording…' : 'Record finding' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-new-finding__error {
  margin: 0;
  padding: 8px 10px;
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--err);
  background: var(--sev-critical-bg);
  border-radius: var(--r-2);
}
</style>
