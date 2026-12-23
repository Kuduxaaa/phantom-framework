<script setup lang="ts">
/**
 * Re-check on a schedule (`docs/guides/assets.md`): how often the
 * vault's in-scope hosts are checked again and with which Discover
 * steps, when it runs next, and what the last run did. Each run checks
 * the scope and engagement rules again, host by host; Run now does one
 * run at once. Off until the user picks an interval.
 */

import { computed, onMounted, ref } from 'vue'
import { assetsApi } from '@/api/resources'
import type { RecheckRead, RecheckStep } from '@/api/assetTypes'
import PButton from '@/components/atoms/PButton.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import { useUiStore } from '@/stores/ui'
import { timeFromNow } from '@/i18n/format'
import { fmtRel } from '@/utils/time'

interface Props {
  vaultId: number
}

const props = defineProps<Props>()

const emit = defineEmits<{
  ran: []
  cancel: []
}>()

const ui = useUiStore()

const STEPS: { value: RecheckStep; label: string; hint: string }[] = [
  { value: 'ports', label: 'Scan ports', hint: 'common TCP ports' },
  { value: 'certificates', label: 'Collect certificates', hint: 'TLS names' },
  { value: 'probe', label: 'Probe web services', hint: 'GET / of each host' },
  { value: 'websockets', label: 'Find WebSockets', hint: 'upgrade handshakes on common paths' },
]

const INTERVALS = [
  { value: '0', label: 'Off' },
  { value: '6', label: 'Every 6 hours' },
  { value: '12', label: 'Every 12 hours' },
  { value: '24', label: 'Every day' },
  { value: '72', label: 'Every 3 days' },
  { value: '168', label: 'Every week' },
]

const plan = ref<RecheckRead | null>(null)
const every = ref<string>('0')
const steps = ref<RecheckStep[]>(['ports', 'certificates'])
const busy = ref<boolean>(false)

const changed = computed<boolean>(() => plan.value !== null && (Number(every.value) !== (plan.value.every_hours ?? 0) || steps.value.join() !== (plan.value.steps ?? []).join()))

const last = computed(() => plan.value?.last_run ?? null)

function adopt(read: RecheckRead): void {
  plan.value = read
  every.value = String(read.every_hours ?? 0)
  steps.value = [...(read.steps ?? ['ports', 'certificates'])]

  if (!INTERVALS.some((item) => item.value === every.value)) {
    INTERVALS.push({ value: every.value, label: `Every ${every.value} hours` })
  }
}

function toggle(step: RecheckStep): void {
  const next = steps.value.includes(step) ? steps.value.filter((item) => item !== step) : [...steps.value, step]

  steps.value = STEPS.map((item) => item.value).filter((item) => next.includes(item))
}

async function attempt(work: () => Promise<RecheckRead>, done?: string): Promise<void> {
  busy.value = true

  try {
    adopt(await work())

    if (done) {
      ui.notify(done)
    }
  } catch (error) {
    ui.notify(error instanceof Error ? error.message : 'The re-check could not be changed', 'danger')
  } finally {
    busy.value = false
  }
}

function save(): Promise<void> {
  return attempt(() => assetsApi.saveRecheck(props.vaultId, { every_hours: Number(every.value), steps: steps.value }), Number(every.value) ? 'Re-check scheduled' : 'Re-check turned off')
}

async function runNow(): Promise<void> {
  await attempt(() => assetsApi.runRecheck(props.vaultId))
  const run = plan.value?.last_run

  if (run) {
    ui.notify(`Re-check done · ${run.created ?? 0} new ${run.created === 1 ? 'asset' : 'assets'}`)
    emit('ran')
  }
}

onMounted(() => attempt(() => assetsApi.recheck(props.vaultId)))
</script>

<template>
  <section class="p-recheck" aria-label="Re-check on a schedule" @keydown.esc="emit('cancel')">
    <div class="p-recheck__row">
      <PSelect v-model="every" :options="INTERVALS" size="sm" label="How often" />
      <div class="p-recheck__steps" role="group" aria-label="Steps">
        <button
          v-for="item in STEPS"
          :key="item.value"
          type="button"
          class="p-recheck__step"
          :class="{ 'is-on': steps.includes(item.value) }"
          :aria-pressed="steps.includes(item.value)"
          :title="item.hint"
          :disabled="busy || (steps.length === 1 && steps.includes(item.value))"
          @click="toggle(item.value)"
        >
          {{ item.label }}
        </button>
      </div>
    </div>

    <div class="p-recheck__row">
      <span class="p-recheck__when">
        <template v-if="plan?.next_run_at">Next run {{ timeFromNow(new Date(plan.next_run_at)) }}</template>
        <template v-else>Off</template>
        <template v-if="last"> · last {{ fmtRel(new Date(last.started_at)) }}, {{ last.created ?? 0 }} new</template>
      </span>
      <PButton size="sm" variant="ghost" :disabled="busy" @click="runNow">Run now</PButton>
      <PButton size="sm" variant="accent" :disabled="busy || !changed" @click="save">Save</PButton>
      <PButton size="sm" variant="ghost" @click="emit('cancel')">Close</PButton>
    </div>

    <ul v-if="last?.outcomes?.length" class="p-recheck__outcomes">
      <li v-for="item in last.outcomes" :key="item.step" :class="{ 'is-error': item.error }">
        <strong>{{ STEPS.find((step) => step.value === item.step)?.label }}</strong>
        <span v-if="item.error">{{ item.error }}</span>
        <span v-else>{{ item.done ?? 0 }} reached<template v-if="item.skipped?.length"> · {{ item.skipped.length }} skipped</template></span>
      </li>
    </ul>

    <p class="p-recheck__note">Each run checks your scope, excluded networks, engagement rules and the emergency stop again, host by host. What it finds arrives as discovered assets for you to review.</p>
  </section>
</template>

<style scoped>
.p-recheck {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px;
  border-radius: var(--r-3);
  background: var(--surface);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-recheck__row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.p-recheck__steps {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.p-recheck__step {
  height: 28px;
  padding: 0 10px;
  border-radius: 999px;
  font-size: 12px;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-recheck__step:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-recheck__step.is-on {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-recheck__step:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-recheck__when {
  flex: 1 1 200px;
  font-size: 12px;
  color: var(--fg-subtle);
}

.p-recheck__outcomes {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
  font-size: 12px;
  color: var(--fg-muted);
}

.p-recheck__outcomes li {
  display: flex;
  gap: 8px;
}

.p-recheck__outcomes strong {
  min-width: 140px;
  font-weight: 500;
  color: var(--fg);
}

.p-recheck__outcomes li.is-error span {
  color: var(--err);
}

.p-recheck__note {
  margin: 0;
  font-size: 12px;
  color: var(--fg-muted);
}

@media (max-width: 639.98px) {
  .p-recheck__outcomes li {
    flex-direction: column;
    gap: 0;
  }
}
</style>
