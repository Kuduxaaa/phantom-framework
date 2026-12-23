<script setup lang="ts">
/**
 * The audit trail's integrity, above the Activity list: whether every
 * sealed row still matches its seal (or the first block that does not,
 * and why), how many newer rows wait for the next seal, the head hash to
 * keep outside Phantom (copied on click), Verify now and Export trail
 * (`docs/reference/audit.md`).
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { API_BASE } from '@/api/http'
import { connectionsApi } from '@/api/resources'
import type { AuditIntegrity } from '@/api/connectionsTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'

const ui = useUiStore()

const state = ref<AuditIntegrity | null>(null)
const busy = ref<boolean>(false)

async function load(seal = false): Promise<void> {
  busy.value = true

  try {
    state.value = seal ? await connectionsApi.sealAudit() : await connectionsApi.auditIntegrity()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function copyHead(): Promise<void> {
  if (state.value) {
    await navigator.clipboard.writeText(state.value.head_hash)
    ui.notify(t('connections.activity.integrity.copied'))
  }
}

onMounted(() => void load())
</script>

<template>
  <section class="p-audit-integrity" :data-ok="state?.ok" :aria-label="t('connections.activity.integrity.label')" :aria-busy="busy">
    <PIcon :name="state && !state.ok ? 'close' : 'shield'" :size="14" />

    <div class="p-audit-integrity__text">
      <template v-if="state">
        <strong v-if="state.ok">{{ t('connections.activity.integrity.ok', { sealed: state.sealed_rows.toLocaleString() }) }}</strong>
        <strong v-else-if="state.broken" role="alert">{{ t('connections.activity.integrity.broken', { reason: state.broken.reason, from: state.broken.from_id + 1, to: state.broken.to_id }) }}</strong>
        <span v-if="state.unsealed_rows">{{ t('connections.activity.integrity.waiting', { count: state.unsealed_rows }) }}</span>
        <button type="button" class="p-audit-integrity__head" :title="t('connections.activity.integrity.headHint')" @click="copyHead">
          {{ t('connections.activity.integrity.head') }} {{ state.head_hash.slice(0, 16) }}…
        </button>
      </template>
      <span v-else class="phantom-skeleton p-audit-integrity__loading" aria-hidden="true" />
    </div>

    <PButton size="sm" variant="ghost" :disabled="busy" @click="load(true)">{{ t('connections.activity.integrity.verify') }}</PButton>
    <a class="p-audit-integrity__export" :href="`${API_BASE}/connections/activity/export`" download>{{ t('connections.activity.integrity.export') }}</a>
  </section>
</template>

<style scoped>
.p-audit-integrity {
  display: flex;
  align-items: center;
  gap: 10px;
  color: var(--fg-muted);
}

.p-audit-integrity[data-ok='false'] {
  color: var(--danger-text, var(--fg));
}

.p-audit-integrity__text {
  display: flex;
  flex: 1;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 12px;
  min-width: 0;
  font-size: 12.5px;
}

.p-audit-integrity__text strong {
  font-weight: 500;
  color: var(--fg);
}

.p-audit-integrity[data-ok='false'] .p-audit-integrity__text strong {
  color: var(--danger-text, var(--fg));
}

.p-audit-integrity__head {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-faint);
}

.p-audit-integrity__head:hover {
  color: var(--fg);
}

.p-audit-integrity__loading {
  width: 220px;
  height: 14px;
  border-radius: var(--r-1);
}

.p-audit-integrity__export {
  font-size: 12px;
  font-weight: 500;
  color: var(--fg-muted);
  text-decoration: none;
}

.p-audit-integrity__export:hover {
  color: var(--fg);
}
</style>
