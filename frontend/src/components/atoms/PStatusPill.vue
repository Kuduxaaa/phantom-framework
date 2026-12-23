<script setup lang="ts">
/**
 * Triage status pill for findings — soft monochrome with a single colored cue.
 */
import { computed } from 'vue'
import type { FindingStatus } from '@/types'
import { enumLabel } from '@/utils/menus/finding'

interface Props {
  status: FindingStatus
}

const props = defineProps<Props>()

interface PillTones {
  fg: string
  dot: string
}

const TONES: Record<FindingStatus, PillTones> = {
  SUSPECTED: { fg: 'var(--fg-muted)', dot: 'var(--fg-faint)' },
  NEW: { fg: 'var(--fg-muted)', dot: 'var(--fg-faint)' },
  TRIAGING: { fg: 'var(--sev-medium)', dot: 'var(--sev-medium)' },
  VALIDATED: { fg: 'var(--fg)', dot: 'var(--fg)' },
  REPORTED: { fg: 'var(--sev-info)', dot: 'var(--sev-info)' },
  ACCEPTED: { fg: 'var(--ok)', dot: 'var(--ok)' },
  RESOLVED: { fg: 'var(--ok)', dot: 'var(--ok)' },
  DUPLICATE: { fg: 'var(--fg-subtle)', dot: 'var(--fg-faint)' },
  FALSE_POSITIVE: { fg: 'var(--fg-subtle)', dot: 'var(--fg-faint)' },
  WONT_FIX: { fg: 'var(--fg-subtle)', dot: 'var(--fg-faint)' },
  REOPENED: { fg: 'var(--err)', dot: 'var(--err)' },
}

const tone = computed<PillTones>(() => TONES[props.status])
const label = computed<string>(() => enumLabel(props.status).toLowerCase())
</script>

<template>
  <span class="p-status-pill" :style="{ color: tone.fg }">
    <span class="pill-dot" :style="{ background: tone.dot }" />
    {{ label }}
  </span>
</template>

<style scoped>
.p-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 12.5px;
  white-space: nowrap;
  text-transform: capitalize;
}
</style>
