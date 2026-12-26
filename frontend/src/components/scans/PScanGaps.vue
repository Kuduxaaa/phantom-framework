<script setup lang="ts">
/**
 * What a scan left out, one entry each: what it is, why it matters, and
 * the step that closes it where there is one.
 */

import { useRouter } from 'vue-router'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import type { ScanRecord } from '@/types'
import type { GapAction, ScanGap } from '@/utils/scanCoverage'

interface Props {
  scan: ScanRecord
  gaps: ScanGap[]
}

const props = defineProps<Props>()

const emit = defineEmits<{ activity: [] }>()

const router = useRouter()
const ui = useUiStore()

const PLACES: Partial<Record<GapAction, { path: string; query?: Record<string, string> }>> = {
  accounts:   { path: '/proxy', query: { tool: 'access' } },
  addAccount: { path: '/proxy', query: { tool: 'access' } },
  callbacks:  { path: '/proxy', query: { tool: 'oob' } },
  browser:    { path: '/browser' },
  signatures: { path: '/signatures' },
  scope:      { path: '/overview', query: { tab: 'scope' } },
}

function act(action: GapAction): void {
  const place = PLACES[action]

  if (place) {
    void router.push(place)
  } else if (action === 'activity') {
    emit('activity')
  } else {
    ui.open('scan', { targetId: props.scan.target_id, url: props.scan.url, engines: props.scan.engines })
  }
}
</script>

<template>
  <ul class="p-gaps">
    <li v-for="gap in gaps" :key="gap.key">
      <strong>{{ gap.title }}</strong>
      <p v-if="gap.text">{{ gap.text }}</p>
      <button v-if="gap.action" type="button" @click="act(gap.action)">{{ t(`coverage.action.${gap.action}`) }}</button>
    </li>
  </ul>
</template>

<style scoped>
.p-gaps {
  display: grid;
  gap: 16px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-gaps strong {
  display: block;
  font-size: 13px;
  font-weight: 500;
  line-height: 1.45;
}

.p-gaps p {
  margin: 2px 0 0;
  font-size: 12.5px;
  line-height: 1.5;
  overflow-wrap: anywhere;
  color: var(--fg-subtle);
}

.p-gaps button {
  margin-top: 4px;
  font-size: 12.5px;
  text-decoration: underline;
  text-decoration-color: var(--line-strong);
  text-underline-offset: 3px;
  color: var(--fg);
  transition: text-decoration-color var(--dur-fast) var(--ease);
}

.p-gaps button:hover {
  text-decoration-color: currentColor;
}
</style>
