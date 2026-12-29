<script setup lang="ts">
/**
 * How far a scan got: what it left out with the step that closes each
 * gap, every stage with what it did, how the site answered and the checks
 * ended, and every number it kept.
 */

import { computed, ref } from 'vue'
import PDisclosure from '@/components/atoms/PDisclosure.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { IconName } from '@/components/icons/icon-paths'
import { t } from '@/i18n'
import type { ScanRecord } from '@/types'
import { coverageNumbers, coverageSplits, type ScanGap } from '@/utils/scanCoverage'
import type { ScanStage } from '@/utils/scanStages'
import PScanGaps from './PScanGaps.vue'
import PScanSplit from './PScanSplit.vue'

interface Props {
  scan:   ScanRecord
  gaps:   ScanGap[]
  stages: ScanStage[]
}

const props = defineProps<Props>()

const emit = defineEmits<{ activity: [] }>()

const ICONS: Record<ScanStage['state'], IconName> = { done: 'check', running: 'dot', waiting: 'clock', stopped: 'close', skipped: 'dot' }

const HEADLINE = ['read', 'inputs', 'exchanges', 'succeeded']

const all = ref<boolean>(false)

const splits = computed(() => coverageSplits(props.scan))
const numbers = computed(() => coverageNumbers(props.scan))
const headline = computed(() => numbers.value.filter((row) => HEADLINE.includes(row.key)))
const rest = computed(() => numbers.value.filter((row) => !HEADLINE.includes(row.key)))
</script>

<template>
  <div class="p-coverage">
    <dl v-if="headline.length" class="p-coverage__headline">
      <div v-for="row in headline" :key="row.key">
        <dt>{{ row.label }}</dt>
        <dd>{{ row.value }}</dd>
      </div>
    </dl>

    <div class="p-coverage__main">
      <section class="p-block">
        <header class="p-block__head"><h2>{{ gaps.length ? t('coverage.missed') : t('coverage.whole') }}</h2></header>
        <PScanGaps v-if="gaps.length" :scan="scan" :gaps="gaps" @activity="emit('activity')" />
        <p v-else class="p-block__empty">{{ t('coverage.wholeText') }}</p>
      </section>

      <section class="p-block">
        <header class="p-block__head"><h2>{{ t('coverage.stages') }}</h2></header>
        <ol class="p-coverage__stages">
          <li v-for="stage in stages" :key="stage.name" :class="`is-${stage.state}`">
            <PIcon :name="ICONS[stage.state]" :size="13" />
            <strong>{{ stage.title }}</strong>
            <span>{{ stage.text }}</span>
            <small>{{ t(`scans.stage.${stage.state}`) }}</small>
          </li>
        </ol>
      </section>
    </div>

    <div v-if="splits.length || rest.length" class="p-coverage__side">
      <PScanSplit v-for="split in splits" :key="split.key" :split="split" />
      <PDisclosure v-if="rest.length" v-model:open="all" :title="t('coverage.numbers')" :count="rest.length">
        <dl class="p-props">
          <div v-for="row in rest" :key="row.key">
            <dt>{{ row.label }}</dt>
            <dd>{{ row.value }}</dd>
          </div>
        </dl>
      </PDisclosure>
    </div>
  </div>
</template>

<style scoped>
.p-coverage {
  display: grid;
  grid-template-columns: minmax(0, 6fr) minmax(0, 5fr);
  align-items: start;
  gap: 40px 64px;
  max-width: 1160px;
}

.p-coverage__headline {
  display: grid;
  grid-column: 1 / -1;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 1px;
  margin: 0;
  overflow: hidden;
  border-radius: var(--r-4);
  background: var(--fill-1);
}

.p-coverage__headline > div {
  padding: 18px 20px 16px;
  box-shadow: 1px 0 0 var(--line), 0 1px 0 var(--line);
}

.p-coverage__side {
  display: grid;
  gap: 40px;
}

.p-coverage__headline dt {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-coverage__headline dd {
  margin: 6px 0 0;
  font-size: var(--t-4xl);
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  letter-spacing: -0.03em;
  line-height: 1.25;
}

.p-coverage__main :deep(.p-gaps) {
  gap: 0;
}

.p-coverage__main :deep(.p-gaps li) {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 0 32px;
  padding: 14px 0;
}

.p-coverage__main :deep(.p-gaps li + li) {
  border-top: 1px solid var(--line-soft);
}

.p-coverage__main :deep(.p-gaps li > :not(button)) {
  grid-column: 1;
}

.p-coverage__main :deep(.p-gaps button) {
  grid-area: 1 / 2 / span 2;
  align-self: center;
  margin: 0;
}

.p-coverage__main {
  display: grid;
  gap: 40px;
}

.p-coverage__stages {
  display: grid;
  grid-template-columns: 13px minmax(110px, 0.7fr) minmax(0, 1fr) auto;
  column-gap: 14px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-coverage__stages li {
  display: grid;
  grid-column: 1 / -1;
  grid-template-columns: subgrid;
  align-items: baseline;
  row-gap: 2px;
  padding: 9px 0;
  font-size: var(--t-base);
  line-height: 1.45;
}

.p-coverage__stages li {
  position: relative;
}

.p-coverage__stages li:not(:last-child)::before {
  content: '';
  position: absolute;
  top: 29px;
  bottom: -9px;
  left: 6px;
  width: 1px;
  background: var(--line-strong);
}

.p-coverage__stages svg {
  align-self: center;
  color: var(--fg-faint);
}

.p-coverage__stages strong {
  font-weight: 500;
}

.p-coverage__stages span {
  color: var(--fg-subtle);
}

.p-coverage__stages small {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-coverage__stages .is-done svg {
  color: var(--ok);
}

.p-coverage__stages .is-stopped :is(svg, small) {
  color: var(--err);
}

.p-coverage__stages :is(.is-skipped, .is-waiting) strong {
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-props {
  --props-label: 210px;
}

.p-props > div {
  padding-bottom: 4px;
}

.p-props dd {
  font-variant-numeric: tabular-nums;
}

@container (max-width: 900px) {
  .p-coverage {
    grid-template-columns: minmax(0, 1fr);
  }
}

@container (max-width: 560px) {
  .p-coverage__stages {
    grid-template-columns: 13px minmax(0, 1fr) auto;
  }

  .p-coverage__stages span {
    grid-column: 2 / -1;
    grid-row: 2;
    margin-top: -10px;
  }

  .p-coverage__headline {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .p-props {
    --props-label: 150px;
  }
}
</style>
