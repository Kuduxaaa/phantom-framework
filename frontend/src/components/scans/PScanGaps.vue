<script setup lang="ts">
/**
 * What a scan left out, one entry each: what it is, why it matters, and
 * the step that closes it where there is one.
 */

import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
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
      <button v-if="gap.action" type="button" @click="act(gap.action)">{{ t(`coverage.action.${gap.action}`) }}<PIcon name="arrow-right" :size="11" /></button>
    </li>
  </ul>
</template>

<style scoped>
.p-gaps {
  display: grid;
  gap: 18px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-gaps strong {
  display: block;
  font-size: var(--t-base);
  font-weight: 500;
  line-height: 1.45;
}

.p-gaps p {
  margin: 3px 0 0;
  font-size: var(--t-base);
  line-height: 1.55;
  overflow-wrap: anywhere;
  color: var(--fg-subtle);
}

.p-gaps button {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  margin-top: 7px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-gaps button svg {
  color: var(--fg-faint);
  transition: transform var(--dur) var(--ease-out);
}

.p-gaps button:hover svg {
  color: var(--fg);
  transform: translateX(2px);
}
</style>
