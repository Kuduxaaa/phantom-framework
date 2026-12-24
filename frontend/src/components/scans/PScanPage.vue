<script setup lang="ts">
/**
 * One scan: progress and live log while it runs; once it is over, what
 * it covered in a few numbers and what it found, by weakness. What it
 * was asked to do stands beside either.
 */

import { ref, watch } from 'vue'
import PBackLink from '@/components/atoms/PBackLink.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PFactStrip from '@/components/molecules/PFactStrip.vue'
import PScanHero from './PScanHero.vue'
import PScanLog from './PScanLog.vue'
import PScanProgress from './PScanProgress.vue'
import PScanResult from './PScanResult.vue'
import PScanSetup from './PScanSetup.vue'
import type { ScanViewState } from '@/composables/useScanView'
import type { ScanRecord } from '@/types'
import { scanFacts } from '@/utils/scanView'

interface Props {
  scan:  ScanRecord
  state: ScanViewState
}

const props = defineProps<Props>()

/**
 * A finished scan shows what it found; the log opens on request, and by
 * itself when the scan failed.
 */
const showLog = ref<boolean>(false)

watch(() => props.scan.status, (status) => {
  showLog.value = status === 'FAILED'
}, { immediate: true })
</script>

<template>
  <div class="p-scan">
    <div class="p-scan__inner">
      <PBackLink to="/scans" label="Scans" />
      <PScanHero :scan="scan" :state="state" />

      <PFactStrip v-if="state.isFinished.value" :facts="scanFacts(scan)" />
      <PScanProgress :scan="scan" :state="state" />

      <div class="p-scan__body">
        <div class="p-scan__main">
          <template v-if="state.isFinished.value">
            <PScanResult :scan="scan" />

            <section>
              <button type="button" class="p-scan__toggle" :aria-expanded="showLog" @click="showLog = !showLog">
                <PIcon name="chevron-right" :size="12" />
                Log <span>{{ state.lines.value.length }}</span>
              </button>
              <PScanLog v-if="showLog" :lines="state.lines.value" :live="false" :scan-id="scan.id" />
            </section>
          </template>

          <PScanLog v-else :lines="state.lines.value" :live="state.isLive.value" :scan-id="scan.id" />
        </div>

        <PScanSetup class="p-scan__side" :scan="scan" />
      </div>
    </div>
  </div>
</template>

<style scoped>
.p-scan {
  flex: 1;
  min-height: 0;
  overflow: auto;
  container-type: inline-size;
}

.p-scan__inner {
  display: flex;
  flex-direction: column;
  gap: 24px;
  max-width: 1080px;
  min-height: 100%;
  margin: 0 auto;
  padding: 40px 48px 56px;
}

.p-scan__body {
  flex: 1;
  display: grid;
  grid-template-columns: minmax(0, 1fr) 264px;
  gap: 32px 56px;
}

.p-scan__main {
  display: flex;
  flex-direction: column;
  gap: 32px;
  min-width: 0;
}

@container (max-width: 820px) {
  .p-scan__inner {
    padding: 28px 24px 40px;
  }

  .p-scan__body {
    grid-template-columns: minmax(0, 1fr);
    grid-template-rows: auto 1fr;
  }

  .p-scan__side {
    grid-row: 2;
  }
}

@container (max-width: 480px) {
  .p-scan__inner {
    gap: 22px;
    padding: 20px 16px 32px;
  }
}

.p-scan__toggle {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 32px;
  font-size: 14px;
  font-weight: 500;
}

.p-scan__toggle span {
  font-weight: 400;
  color: var(--fg-faint);
}

.p-scan__toggle svg {
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

.p-scan__toggle[aria-expanded='true'] svg {
  transform: rotate(90deg);
}
</style>
