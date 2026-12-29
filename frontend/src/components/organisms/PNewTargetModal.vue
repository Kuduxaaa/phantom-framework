<script setup lang="ts">
/**
 * "New target" modal: adds a host, URL, or wildcard to the active workspace.
 *
 * Can open with an `identifier` and `type` filled in, for an asset Phantom
 * discovered. Submits via the targets store and shows backend errors (such as a target
 * outside the workspace scope) inline. An address with a port can also
 * limit testing to that port, which writes it to the scope; when the host is
 * already a target, the port is added to it. That choice and an error have
 * room kept for them, so the buttons stay where they are. Two-way bound via `v-model:open`.
 */
import { computed, ref, watch } from 'vue'
import PComposer from './PComposer.vue'
import PFormField from '../atoms/PFormField.vue'
import PInput from '../atoms/PInput.vue'
import PSelect from '../atoms/PSelect.vue'
import PButton from '../atoms/PButton.vue'
import { scopeApi } from '@/api/resources'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import type { TargetType } from '@/types'
import { hostOfUrl, startUrl } from '@/utils/scanForm'
import { checkScopePattern, portsOf } from '@/utils/scopePatterns'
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
const workspace = useWorkspaceStore()

const identifier = ref<string>(props.identifier ?? '')
const targetType = ref<TargetType>(props.type ?? 'WEB')
const description = ref<string>('')
const portChoice = ref<boolean | null>(null)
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

const canSubmit = computed<boolean>(() => identifier.value.trim() !== '' && !submitting.value && duplicate.value === null)

/**
 * The target this would only duplicate, named as it would be stored, or
 * null. Adding a new port to the scope of a host that is already a target
 * is a real change, so it is not a duplicate.
 */
const duplicate = computed<string | null>(() => {
  const host = hostOfUrl(identifier.value.trim())
  const known = host ? targets.items.find((target) => target.identifier === host) : undefined

  if (!known) {
    return null
  }

  if (onlyPort.value && limit.value && !workspace.current?.scope_rules.in.includes(limit.value)) {
    return null
  }

  return (onlyPort.value && limit.value) || known.identifier
})

const hostLevel = computed<boolean>(() => {
  const value = identifier.value.trim()

  return value.includes('://') || /:\d+(\/|$)/.test(value)
})

const hint = computed<string>(() => (hostLevel.value
  ? `${limit.value && onlyPort.value ? '' : 'Covers the whole host, on every port. '}Scans start from the address you typed.`
  : 'Domain, URL, or wildcard. e.g., api.example.com or *.example.com'))

/**
 * The `host:port` testing can be limited to: the address names a port,
 * and no scope entry already lets the whole host through.
 */
const limit = computed<string | null>(() => {
  const value = identifier.value.trim()
  const host = hostOfUrl(value)

  if (!host || !new URL(startUrl(value)).port || portsOf(host, workspace.current?.scope_rules.in ?? []) === 'every') {
    return null
  }

  const checked = checkScopePattern(startUrl(value))

  return 'pattern' in checked ? checked.pattern : null
})

/**
 * A typed port is the one meant, so testing is limited to it unless the
 * user says otherwise. It is only offered when that would switch the
 * scope on over targets that are not listed in it.
 */
const onlyPort = computed<boolean>({
  get: () => portChoice.value ?? Boolean(workspace.current?.scope_enabled || !targets.items.length),
  set: (value) => {
    portChoice.value = value
  },
})

/**
 * Put one port in the scope and switch the scope on. Resolves to whether
 * the scope did not have it yet.
 */
async function restrict(pattern: string): Promise<boolean> {
  const added = !workspace.current?.scope_rules.in.includes(pattern)

  if (added) {
    await scopeApi.add({ value: pattern, effect: 'include' })
  }

  if (!workspace.current?.scope_enabled) {
    await workspace.update({ scope_enabled: true })
  }

  await workspace.refresh()

  return added
}

watch(() => props.open, (open) => {
    if (open) {
      error.value = null
    }
  },
)

watch([identifier, portChoice], () => {
  error.value = null
})

function close(): void {
  emit('update:open', false)
}

function reset(): void {
  identifier.value = ''
  targetType.value = 'WEB'
  description.value = ''
  portChoice.value = null
  error.value = null
}

async function submit(): Promise<void> {
  if (!canSubmit.value) {
    return
  }

  submitting.value = true
  error.value = null

  try {
    const added = onlyPort.value && limit.value ? await restrict(limit.value) : false

    const known = onlyPort.value && limit.value ? targets.items.find((target) => target.identifier === hostOfUrl(identifier.value.trim())) : undefined

    if (known && !added) {
      error.value = `${limit.value} is already a target`

      return
    }

    if (known) {
      ui.notify(`${limit.value} added to the scope of ${known.identifier}`)
      reset()
      close()

      return
    }

    const target = await targets.create({
      identifier: identifier.value.trim(),
      target_type: targetType.value,
      description: description.value.trim() || null,
    })

    rememberAddress(target.identifier, identifier.value)
    ui.notify(`Target ${(onlyPort.value && limit.value) || target.identifier} added`)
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
      <PFormField label="Identifier" required :hint="hint" :problem="duplicate ? `${duplicate} is already a target` : undefined">
        <PInput v-model="identifier" placeholder="api.example.com" mono autofocus @keydown.enter.prevent="submit" />
      </PFormField>

      <PFormField label="Type">
        <PSelect v-model="targetType" :options="TYPE_OPTIONS" />
      </PFormField>
    </div>

    <PFormField label="Description" hint="Optional. Notes about scope or testing constraints.">
      <PInput v-model="description" placeholder="Public REST API used by the mobile app" @keydown.enter.prevent="submit" />
    </PFormField>

    <div class="p-new-target__more">
      <label v-if="limit" class="p-new-target__limit">
        <input v-model="onlyPort" type="checkbox" />
        <span>
          Test only {{ limit }}
          <small>{{ workspace.current?.scope_enabled ? 'Adds it to Scope.' : 'Adds it to Scope and turns Scope on, so anything not listed there is refused.' }}</small>
        </span>
      </label>

      <div v-if="error" class="p-new-target__error" role="alert">{{ error }}</div>
    </div>

    <template #footer>
      <PButton variant="ghost" @click="close">Cancel</PButton>
      <PButton variant="accent" :disabled="!canSubmit" @click="submit">
        {{ submitting ? 'Adding…' : 'Add target' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-new-target__more {
  display: grid;
  gap: 10px;
}

.p-new-target__more:empty {
  display: none;
}

.p-new-target__limit {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-new-target__limit input {
  margin: 2px 0 0;
  accent-color: var(--fg);
}

.p-new-target__limit small {
  display: block;
  margin-top: 2px;
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-subtle);
}

.p-new-target__error {
  font-size: var(--t-sm);
  color: var(--err);
  line-height: 1.5;
}

</style>
