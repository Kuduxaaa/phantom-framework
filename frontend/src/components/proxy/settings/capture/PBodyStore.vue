<script setup lang="ts">
/**
 * The store of captured bodies, shared by every workspace: each body is
 * kept once per content, keyed by its SHA-256, apart from the flows that
 * refer to it. Shows how many distinct bodies it holds for how many
 * references, and runs the full integrity check (every hash recomputed,
 * bodies no flow refers to removed).
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { captureApi } from '@/api/resources'
import type { BodyStoreStats, BodyStoreVerify } from '@/api/captureTypes'
import { useUiStore } from '@/stores/ui'
import { formatSize } from '@/utils/captureLimits'

const ui = useUiStore()

const stats = ref<BodyStoreStats | null>(null)
const result = ref<BodyStoreVerify | null>(null)
const busy = ref<boolean>(false)

async function load(): Promise<void> {
  stats.value = await captureApi.bodies().catch(() => null)
}

async function verify(): Promise<void> {
  busy.value = true

  try {
    result.value = await captureApi.verifyBodies()
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="p-body-store">
    <p v-if="stats" class="p-body-store__line">
      <strong>{{ stats.bodies.toLocaleString() }}</strong> distinct bodies, {{ formatSize(stats.bytes) }},
      for {{ stats.references.toLocaleString() }} references
      <template v-if="stats.orphans"> · {{ stats.orphans.toLocaleString() }} no longer referenced</template>
    </p>

    <div class="p-body-store__check">
      <PButton size="sm" variant="ghost" :disabled="busy" @click="verify">{{ busy ? 'Verifying…' : 'Verify integrity' }}</PButton>
      <span v-if="result" role="status" :class="{ 'is-broken': result.broken.length }">
        <template v-if="result.broken.length">{{ result.broken.length }} of {{ result.checked.toLocaleString() }} bodies no longer match their hash</template>
        <template v-else>All {{ result.checked.toLocaleString() }} bodies match their hash</template>
        <template v-if="result.orphans_removed"> · {{ result.orphans_removed }} unreferenced removed</template>
      </span>
    </div>
  </div>
</template>

<style scoped>
.p-body-store {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid var(--line-soft);
}

.p-body-store__line {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-body-store__line strong {
  color: var(--fg);
  font-weight: 500;
}

.p-body-store__check {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: var(--t-sm);
  color: var(--ok);
}

.p-body-store__check .is-broken {
  color: var(--err);
}
</style>
