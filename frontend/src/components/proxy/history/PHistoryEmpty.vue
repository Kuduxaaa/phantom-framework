<script setup lang="ts">
/**
 * What the HTTP history shows before any traffic is loaded: skeleton rows
 * shaped like its columns while the first page loads, the reason and a
 * Retry button when loading failed, otherwise how to point a browser at
 * the proxy (with a button that starts capture when this workspace is
 * not capturing), or import a HAR file instead. The same states as every
 * data table (`PTableStatus`), with a skeleton that matches History.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PHarImport from '@/components/proxy/har/PHarImport.vue'
import PTableStatus from '@/components/table/PTableStatus.vue'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'

const proxy = useProxyStore()
const ui = useUiStore()

const importing = ref<boolean>(false)

const starting = ref<boolean>(false)

async function startCapture(): Promise<void> {
  starting.value = true

  try {
    await proxy.togglePause()
  } catch (error) {
    ui.fail(error)
  } finally {
    starting.value = false
  }
}

const setupHint = computed<string>(() => {
  const status = proxy.status
  const address = status ? `${status.host}:${status.port}` : 'the proxy address'
  const start = proxy.capturingHere ? '' : 'Start capture, then s'

  return `${start || 'S'}et your browser's HTTP and HTTPS proxy to ${address}. To read HTTPS, install the proxy CA certificate from Proxy settings.`
})
</script>

<template>
  <div class="p-history__empty">
    <div v-if="proxy.loading" class="p-history__loading" role="status" aria-busy="true" aria-label="Loading">
      <div v-for="line in 10" :key="line" class="p-history__bone-row">
        <span class="phantom-skeleton" style="width: 48px" aria-hidden="true" />
        <span class="phantom-skeleton" style="width: 56px" aria-hidden="true" />
        <span class="phantom-skeleton" :style="{ width: `${140 + ((line * 37) % 90)}px` }" aria-hidden="true" />
        <span class="phantom-skeleton" :style="{ width: `${220 + ((line * 53) % 200)}px` }" aria-hidden="true" />
      </div>
    </div>

    <PTableStatus
      v-else-if="proxy.loadError"
      :loading="false"
      :count="0"
      :error="proxy.loadError"
      empty-title=""
      @retry="proxy.load().catch(() => undefined)"
    />

    <PEmptyTorii v-else title="No traffic yet" :hint="setupHint">
      <template #action>
        <PButton v-if="!proxy.capturingHere" variant="accent" :disabled="starting" @click="startCapture">Start capture</PButton>
        <PButton variant="secondary" @click="importing = true">
          <template #icon><PIcon name="upload" :size="12" /></template>
          Import a HAR file
        </PButton>
      </template>
    </PEmptyTorii>

    <PHarImport v-if="importing" v-model:open="importing" />
  </div>
</template>

<style scoped>
.p-history__empty {
  flex: 1;
  display: flex;
  min-height: 0;
}

.p-history__empty > :only-child {
  flex: 1;
}

.p-history__loading {
  display: grid;
  align-content: start;
  gap: 14px;
  padding: 18px 24px;
}

.p-history__bone-row {
  display: flex;
  gap: 18px;
}

.p-history__bone-row span {
  height: 12px;
  border-radius: var(--r-1);
}
</style>
