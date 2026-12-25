<script setup lang="ts">
/**
 * "New target" modal: adds a host, URL, or wildcard to the active workspace.
 *
 * Can open with an `identifier` and `type` filled in, for an asset Phantom
 * discovered. Submits via the targets store and shows backend errors (such as a target
 * outside the workspace scope) inline. Two-way bound via `v-model:open`.
 */
import { computed, ref, watch } from 'vue'
import PComposer from './PComposer.vue'
import PFormField from '../atoms/PFormField.vue'
import PInput from '../atoms/PInput.vue'
import PSelect from '../atoms/PSelect.vue'
import PButton from '../atoms/PButton.vue'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { TargetType } from '@/types'
import { rememberAddress } from '@/utils/typedAddress'

interface Props {
  open:        boolean
  identifier?: string
  type?:       TargetType
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const targets = useTargetsStore()
const ui = useUiStore()

const identifier = ref<string>(props.identifier ?? '')
const targetType = ref<TargetType>(props.type ?? 'WEB')
const description = ref<string>('')
const submitting = ref<boolean>(false)
const error = ref<string | null>(null)

const TYPE_OPTIONS = [
  { value: 'WEB', label: 'Web application' },
  { value: 'API', label: 'API endpoint' },
  { value: 'MOBILE', label: 'Mobile app' },
  { value: 'NETWORK', label: 'Network host' },
  { value: 'CLOUD', label: 'Cloud resource' },
  { value: 'OTHER', label: 'Other' },
]

const canSubmit = computed<boolean>(() => identifier.value.trim() !== '' && !submitting.value)

const hostLevel = computed<boolean>(() => {
  const value = identifier.value.trim()

  return value.includes('://') || /:\d+(\/|$)/.test(value)
})

watch(() => props.open, (open) => {
    if (open) {
      error.value = null
    }
  },
)

function close(): void {
  emit('update:open', false)
}

function reset(): void {
  identifier.value = ''
  targetType.value = 'WEB'
  description.value = ''
  error.value = null
}

async function submit(): Promise<void> {
  if (!canSubmit.value) {
    return
  }

  submitting.value = true
  error.value = null

  try {
    const target = await targets.create({
      identifier: identifier.value.trim(),
      target_type: targetType.value,
      description: description.value.trim() || null,
    })

    rememberAddress(target.identifier, identifier.value)
    ui.notify(`Target ${target.identifier} added`)
    reset()
    close()
  } catch (failure) {
    error.value = failure instanceof Error ? failure.message : 'Cannot add the target'
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <PComposer
    :open="open"
    title="New target"
    description="A site, address or app you are allowed to test."
    @update:open="(v: boolean) => emit('update:open', v)"
  >
    <div class="p-composer-row p-composer-row--wide-first">
      <PFormField label="Identifier" required hint="Domain, URL, or wildcard. e.g., api.example.com or *.example.com">
        <PInput v-model="identifier" placeholder="api.example.com" mono autofocus />
      </PFormField>

      <PFormField label="Type">
        <PSelect v-model="targetType" :options="TYPE_OPTIONS" />
      </PFormField>
    </div>

    <p v-if="hostLevel" class="p-new-target__note">
      A target covers the whole host, on every port. New scans start from the address you typed; to restrict ports, use Scope.
    </p>

    <PFormField label="Description" hint="Optional. Notes about scope or testing constraints.">
      <PInput v-model="description" placeholder="Public REST API used by the mobile app" />
    </PFormField>

    <div v-if="error" class="p-new-target__error" role="alert">{{ error }}</div>

    <template #footer>
      <PButton variant="ghost" @click="close">Cancel</PButton>
      <PButton variant="accent" :disabled="!canSubmit" @click="submit">
        {{ submitting ? 'Adding…' : 'Add target' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-new-target__error {
  font-size: var(--t-sm);
  color: var(--err);
  line-height: 1.5;
}

.p-new-target__note {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
  line-height: 1.5;
  margin: 0;
}
</style>
