<script setup lang="ts">
/**
 * What is known about a target, one line each: status and type (changed
 * in place and saved at once), what the scope lets through, where the
 * first scan will start or what was scanned, address, when it was added and the technology scans detected. Lines without a value are left out.
 */

import { computed, ref } from 'vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Target, TargetStatus, TargetType } from '@/types'
import { SCOPE_PATH } from '@/utils/navItems'
import { portsOf } from '@/utils/scopePatterns'
import { fmtRel } from '@/utils/time'
import { typedAddress } from '@/utils/typedAddress'

interface Props {
  target: Target
  sites:  string[]
}

const props = defineProps<Props>()

const targets = useTargetsStore()
const ui = useUiStore()
const workspace = useWorkspaceStore()

const saving = ref<boolean>(false)

const TYPES: Record<TargetType, string> = {
  WEB:     'Web application',
  API:     'API',
  MOBILE:  'Mobile app',
  NETWORK: 'Network host',
  CLOUD:   'Cloud resource',
  OTHER:   'Other',
}

const STATUSES: Record<TargetStatus, string> = {
  ACTIVE:      'Active',
  VULNERABLE:  'Vulnerable',
  ARCHIVED:    'Archived',
  BLACKLISTED: 'Do not test',
}

const choices = computed(() => [
  { key: 'status' as const,      label: 'Status', value: props.target.status,      options: STATUSES as Record<string, string> },
  { key: 'target_type' as const, label: 'Type',   value: props.target.target_type, options: TYPES as Record<string, string> },
])

/**
 * What the scope means for this target; a port limit is named only when
 * nothing wider lets the host through.
 */
const scope = computed<string>(() => {
  const current = workspace.current

  if (!current?.scope_enabled) {
    return 'Off, any port'
  }

  const ports = portsOf(props.target.identifier, current.scope_rules.in)

  return ports === 'every' || !ports.length ? 'On' : `Only port ${ports.join(', ')}`
})

const facts = computed(() => [
  { label: 'Starts at', value: props.sites.length ? '' : typedAddress(props.target.identifier)?.replace(/\/$/, '') ?? '' },
  { label: 'Scanned',   value: props.sites.join(', ') },
  { label: 'Address',   value: props.target.ip_address && props.target.ip_address !== props.target.identifier ? props.target.ip_address : '' },
  { label: 'Added',     value: props.target.created_at ? fmtRel(props.target.created_at) : '' },
  { label: 'Runs',      value: props.target.tech_stack.join(', ') },
].filter((fact) => fact.value))

async function change(key: 'status' | 'target_type', value: string): Promise<void> {
  saving.value = true

  try {
    await targets.update(props.target.id, { [key]: value })
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <dl class="p-props">
    <div v-for="choice in choices" :key="choice.key">
      <dt>{{ choice.label }}</dt>
      <dd>
        <DropdownMenu>
          <DropdownMenuTrigger as-child>
            <button type="button" :disabled="saving" :aria-label="`${choice.label}: ${choice.options[choice.value]}`">{{ choice.options[choice.value] }}</button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" class="w-48">
            <DropdownMenuRadioGroup :model-value="choice.value" @update:model-value="(value) => change(choice.key, String(value))">
              <DropdownMenuRadioItem v-for="(label, value) in choice.options" :key="value" :value="value">{{ label }}</DropdownMenuRadioItem>
            </DropdownMenuRadioGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </dd>
    </div>
    <div>
      <dt>Scope</dt>
      <dd><RouterLink :to="SCOPE_PATH">{{ scope }}</RouterLink></dd>
    </div>
    <div v-for="fact in facts" :key="fact.label">
      <dt>{{ fact.label }}</dt>
      <dd>{{ fact.value }}</dd>
    </div>
  </dl>
</template>
