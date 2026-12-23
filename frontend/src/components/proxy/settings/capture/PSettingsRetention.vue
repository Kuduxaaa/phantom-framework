<script setup lang="ts">
/**
 * "Storage and retention" card: what the active vault's history holds,
 * the retention policy (one for every vault, each limit applied per
 * vault) edited on a draft, the schedule, a cleanup preview and run, and
 * the last scheduled run.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PRetentionCleanup from './PRetentionCleanup.vue'
import PRetentionLimits from './PRetentionLimits.vue'
import PBodyStore from './PBodyStore.vue'
import PRetentionStats from './PRetentionStats.vue'
import PSettingRow from './PSettingRow.vue'
import PSettingsCard from '../PSettingsCard.vue'
import type { RetentionPolicy } from '@/api/captureTypes'
import { useCaptureStore } from '@/stores/capture'
import { flowCount, formatSize, hasLimit, retentionError } from '@/utils/captureLimits'
import { fmtRel } from '@/utils/time'

const TEXT = 'Keep history from growing without bound. The oldest requests go first; bookmarked, tagged or noted flows are kept unless you include them.'

const capture = useCaptureStore()

const draft = ref<RetentionPolicy | null>(null)

const saved = computed<RetentionPolicy | null>(() => capture.retention?.policy ?? null)
const dirty = computed<boolean>(() => JSON.stringify(draft.value) !== JSON.stringify(saved.value))
const error = computed<string | null>(() => (draft.value ? retentionError(draft.value) : null))
const lastRun = computed(() => capture.retention?.last_run ?? null)

function reset(): void {
  draft.value = saved.value ? { ...saved.value } : null
}

watch(saved, reset, { immediate: true })

async function save(): Promise<void> {
  if (!draft.value) {
    return
  }

  const policy = draft.value
  const message = policy.enabled && hasLimit(policy) ? `Cleanup runs every ${policy.interval_minutes} min` : 'Retention policy saved'

  await capture.saveRetention({ ...policy }, message)
}
</script>

<template>
  <PSettingsCard icon="vault" title="Storage and retention" :text="TEXT">
    <PRetentionStats :stats="capture.stats" />
    <PBodyStore />

    <template v-if="draft">
      <PRetentionLimits :policy="draft" :disabled="capture.saving" />

      <PSettingRow
        v-model="draft.include_annotated"
        title="Include annotated flows"
        text="Let limits delete bookmarked, tagged or noted flows too."
        :disabled="capture.saving"
      />

      <PSettingRow
        v-model="draft.enabled"
        title="Clean up automatically"
        text="Apply the limits on a schedule."
        :disabled="capture.saving"
      >
        <label v-if="draft.enabled" class="p-retention__interval">
          Every
          <input v-model.number="draft.interval_minutes" type="number" min="1" max="1440" aria-label="Minutes between runs" />
          minutes
          <span v-if="!hasLimit(draft)" class="p-retention__note">Needs at least one limit to do anything.</span>
        </label>
      </PSettingRow>

      <p v-if="error" class="p-retention__error">{{ error }}</p>

      <div v-if="dirty" class="p-retention__save">
        <PButton variant="ghost" :disabled="capture.saving" @click="reset">Discard</PButton>
        <PButton variant="accent" :disabled="capture.saving || Boolean(error)" @click="save">Save policy</PButton>
      </div>

      <PRetentionCleanup :policy="draft" :invalid="Boolean(error)" />

      <p v-if="lastRun" class="p-retention__last" :class="{ 'is-error': lastRun.error }">
        Last scheduled run {{ fmtRel(new Date(lastRun.at)) }}:
        <template v-if="lastRun.error">{{ lastRun.error }}</template>
        <template v-else>{{ flowCount(lastRun.deleted) }} deleted across {{ lastRun.vaults }} {{ lastRun.vaults === 1 ? 'vault' : 'vaults' }}, {{ formatSize(lastRun.bytes) }} freed</template>
      </p>
    </template>

    <div v-else class="p-retention__loading" role="status" aria-busy="true" aria-label="Loading"><span class="phantom-skeleton" aria-hidden="true" /></div>
  </PSettingsCard>
</template>

<style scoped>
.p-retention__interval {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-retention__interval input {
  width: 72px;
  height: 30px;
  padding: 0 10px;
  border: 0;
  outline: none;
  border-radius: var(--r-2);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
  font-family: var(--font-mono);
  font-size: 12.5px;
  color: var(--fg);
}

.p-retention__note {
  font-size: 12px;
  color: var(--warn);
}

.p-retention__error {
  margin: 0;
  font-size: 12px;
  color: var(--err);
}

.p-retention__save {
  display: flex;
  justify-content: flex-end;
  gap: 6px;
}

.p-retention__last {
  margin: 0;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-retention__last.is-error {
  color: var(--err);
}

.p-retention__loading span {
  display: block;
  height: 120px;
  border-radius: var(--r-3);
}
</style>
