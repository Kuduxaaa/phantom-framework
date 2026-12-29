<script setup lang="ts">
/**
 * How long finished scans are kept, at the foot of the scan history:
 * forever, or 30, 90 or 365 days after they ended (the newest three of
 * each target always stay). Findings stay when their scan goes.
 */

import { onMounted, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { scansApi } from '@/api/resources'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'

const scans = useScansStore()
const ui = useUiStore()

const days = ref<string>('forever')

const CHOICES = [['forever', 'Keep forever'], ['30', '30 days'], ['90', '90 days'], ['365', '1 year']] as const

onMounted(async () => {
  const retention = await scansApi.retention().catch(() => null)

  days.value = retention?.days ? String(retention.days) : 'forever'
})

async function choose(value: string): Promise<void> {
  try {
    await scansApi.setRetention({ days: value === 'forever' ? null : Number(value), keep_latest: 3 })
    days.value = value
    ui.notify(value === 'forever' ? 'Finished scans are kept' : `Finished scans are kept ${value} days; the newest three of each target stay`)
    await scans.load()
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-retention" title="How long finished scans are kept">
        <PIcon name="clock" :size="12" />
        {{ days === 'forever' ? 'Old scans are kept' : `Old scans go after ${days} days` }}
      </button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end" class="w-56">
      <DropdownMenuLabel>Keep finished scans</DropdownMenuLabel>
      <DropdownMenuRadioGroup :model-value="days" @update:model-value="(value) => choose(String(value))">
        <DropdownMenuRadioItem v-for="[value, label] in CHOICES" :key="value" :value="value">{{ label }}</DropdownMenuRadioItem>
      </DropdownMenuRadioGroup>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-retention {
  display: inline-flex;
  align-items: center;
  align-self: flex-start;
  gap: 6px;
  width: auto;
  margin-inline: 0;
  padding: 4px 6px;
  border: 0;
  border-radius: var(--r-1);
  background: none;
  font: inherit;
  font-size: var(--t-sm);
  color: var(--fg-faint);
  cursor: pointer;
}

.p-retention:hover,
.p-retention[data-state='open'] {
  background: var(--hover);
  color: var(--fg);
}
</style>
