<script setup lang="ts">
/**
 * What a scan left out, at the foot of its findings: how it ended, and
 * the gaps under it. A long list of findings needs the room, so there it
 * starts closed.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { t, tn } from '@/i18n'
import type { ScanRecord } from '@/types'
import type { ScanGap } from '@/utils/scanCoverage'
import { outcomeLabel } from '@/utils/scanView'
import PScanGaps from './PScanGaps.vue'

interface Props {
  scan:    ScanRecord
  gaps:    ScanGap[]
  closed?: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ activity: [] }>()

const open = ref<boolean>(!props.closed)

const title = computed<string>(() => (props.scan.summary.coverage?.reasons?.length && outcomeLabel(props.scan)) || t('coverage.missed'))
</script>

<template>
  <section class="p-missed">
    <button type="button" :aria-expanded="open" @click="open = !open">
      <i aria-hidden="true" />
      <strong>{{ title }}</strong>
      <span>{{ tn('coverage.gaps', gaps.length) }}</span>
      <PIcon :name="open ? 'chevron-down' : 'chevron-up'" :size="12" />
    </button>
    <PScanGaps v-if="open" class="p-missed__gaps" :scan="scan" :gaps="gaps" @activity="emit('activity')" />
  </section>
</template>

<style scoped>
.p-missed {
  display: flex;
  flex-direction: column;
  min-height: 0;
  margin: 0 12px 12px;
  border-radius: var(--r-4);
  background: var(--fill-1);
}

.p-missed > button {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 12px;
  width: 100%;
  min-height: 44px;
  padding: 0 14px 0 16px;
  border-radius: inherit;
  font-size: var(--t-base);
  text-align: left;
}

.p-missed > button:hover {
  background: var(--hover);
}

.p-missed > button:focus-visible {
  outline-offset: -2px;
}

.p-missed i {
  width: 6px;
  height: 6px;
  flex-shrink: 0;
  margin: 0 4px;
  border-radius: 50%;
  background: var(--warn);
}

.p-missed > button strong {
  flex: 1;
  font-weight: 500;
}

.p-missed > button span,
.p-missed > button svg {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-missed__gaps {
  min-height: 0;
  overflow: auto;
  padding: 6px 16px 18px 42px;
}
</style>
