<script setup lang="ts">
/**
 * Quiet hours in the head of the notifications popover: pause for a
 * while, or keep a daily maintenance window in this browser's time
 * zone. Notifications raised meanwhile are held and appear when it ends.
 */

import { computed, onMounted, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { notificationsApi } from '@/api/resources'
import type { QuietHours } from '@/api/types'
import { useUiStore } from '@/stores/ui'

const ui = useUiStore()

const quiet = ref<QuietHours>({ until: null, daily: null })
const start = ref<string>('22:00')
const end = ref<string>('07:00')

const PAUSES = [{ hours: 1, label: '1 hour' }, { hours: 8, label: '8 hours' }, { hours: 24, label: '24 hours' }]

onMounted(async () => {
  quiet.value = await notificationsApi.quiet().catch(() => quiet.value)
  start.value = quiet.value.daily?.start ?? start.value
  end.value = quiet.value.daily?.end ?? end.value
})

const pausedUntil = computed<Date | null>(() => {
  const until = quiet.value.until ? new Date(quiet.value.until) : null

  return until && until.getTime() > Date.now() ? until : null
})

const label = computed<string>(() => (pausedUntil.value ? `Paused until ${pausedUntil.value.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : 'Quiet hours'))

async function save(next: QuietHours): Promise<void> {
  try {
    quiet.value = await notificationsApi.setQuiet(next)
  } catch (failure) {
    ui.fail(failure)
  }
}

function pause(hours: number | null): void {
  void save({ ...quiet.value, until: hours === null ? null : new Date(Date.now() + hours * 3_600_000).toISOString() })
}

function setDaily(on: boolean): void {
  void save({ ...quiet.value, daily: on ? { start: start.value, end: end.value, tz: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' } : null })
}
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-quiet" :class="{ 'is-on': pausedUntil || quiet.daily }" :aria-label="label" :title="label"><PIcon name="moon" :size="15" /></button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end" class="w-56">
      <DropdownMenuItem v-if="pausedUntil" @select="pause(null)">Resume now</DropdownMenuItem>
      <template v-else>
        <DropdownMenuItem v-for="item in PAUSES" :key="item.hours" @select="pause(item.hours)">Pause for {{ item.label }}</DropdownMenuItem>
      </template>
      <DropdownMenuSeparator class="bg-hair" />
      <DropdownMenuCheckboxItem :model-value="quiet.daily !== null" @select.prevent @update:model-value="(value) => setDaily(value === true)">Quiet every day</DropdownMenuCheckboxItem>
      <div v-if="quiet.daily" class="p-quiet__times" @keydown.stop>
        <input v-model="start" type="time" aria-label="Quiet from" @change="setDaily(true)" />
        <span aria-hidden="true">–</span>
        <input v-model="end" type="time" aria-label="Quiet until" @change="setDaily(true)" />
      </div>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-quiet {
  width: 30px;
  height: 30px;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-quiet:hover,
.p-quiet.is-on {
  color: var(--fg);
}

.p-quiet:hover {
  background: var(--hover);
}

.p-quiet__times {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 4px 8px 8px;
  color: var(--fg-faint);
}

.p-quiet__times input {
  min-width: 0;
  flex: 1;
  height: 28px;
  padding: 0 6px;
  border-radius: var(--r-1);
  background: var(--surface-3);
  color: var(--fg);
  font-size: var(--t-sm);
}
</style>
