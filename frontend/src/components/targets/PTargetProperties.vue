<script setup lang="ts">
/**
 * What is known about a target, one line each: status and type (changed
 * in place and saved at once), address, risk, when it was last scanned
 * and the technology scans detected. Lines without a value are left out.
 */

import { computed, ref } from 'vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { Target, TargetStatus, TargetType } from '@/types'
import { fmtRel } from '@/utils/time'

interface Props {
  target: Target
}

const props = defineProps<Props>()

const targets = useTargetsStore()
const ui = useUiStore()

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

const facts = computed(() => [
  { label: 'Address',   value: props.target.ip_address && props.target.ip_address !== props.target.identifier ? props.target.ip_address : '' },
  { label: 'Risk',      value: props.target.risk_score ? `${props.target.risk_score} of 100` : '' },
  { label: 'Scanned',   value: props.target.last_scanned_at ? fmtRel(props.target.last_scanned_at) : 'Never' },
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
    <div v-for="fact in facts" :key="fact.label">
      <dt>{{ fact.label }}</dt>
      <dd>{{ fact.value }}</dd>
    </div>
  </dl>
</template>

<style scoped>
.p-props {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
}

.p-props > div {
  display: grid;
  grid-template-columns: 84px minmax(0, 1fr);
  align-items: baseline;
  min-height: 30px;
  font-size: 13px;
}

.p-props dt {
  color: var(--fg-faint);
}

.p-props dd {
  margin: 0;
  line-height: 1.5;
  overflow-wrap: anywhere;
}

.p-props button {
  margin: -4px -8px;
  padding: 4px 8px;
  border-radius: var(--r-2);
  color: var(--fg);
}

.p-props button:hover,
.p-props button[data-state='open'] {
  background: var(--hover);
}
</style>
