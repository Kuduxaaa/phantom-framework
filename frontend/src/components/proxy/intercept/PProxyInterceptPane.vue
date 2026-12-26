<script setup lang="ts">
/**
 * Intercept: hold requests and responses in flight, edit them, then
 * forward or drop each one.
 *
 * The toolbar carries the interception switch (independent of starting
 * and stopping the proxy) and what to hold. The queue lists held items
 * oldest first with the time left before the backend forwards them
 * unchanged; the editor is the shared message editor. Ctrl/⌘+Enter
 * forwards, Ctrl/⌘+Backspace drops, and ↑/↓ walk the queue.
 */

import { ref } from 'vue'
import PInterceptEditor from './PInterceptEditor.vue'
import PInterceptEmpty from './PInterceptEmpty.vue'
import PInterceptQueue from './PInterceptQueue.vue'
import PInterceptRules from './PInterceptRules.vue'
import PInterceptToolbar from './PInterceptToolbar.vue'
import { useInterceptQueue } from '@/composables/useInterceptQueue'
import { useInterceptStore } from '@/stores/intercept'

const intercept = useInterceptStore()

const { detail, draft, check, busy, toggle, forward, drop, releaseAll } = useInterceptQueue()

const rulesOpen = ref<boolean>(false)
</script>

<template>
  <div class="p-intercept">
    <PInterceptToolbar @toggle="toggle" @rules="rulesOpen = true" @release-all="releaseAll" />

    <PInterceptRules v-model:open="rulesOpen" />

    <PInterceptEmpty v-if="intercept.loadError || !intercept.held.length" @toggle="toggle('enabled')" />

    <div v-else class="p-intercept__body">
      <PInterceptQueue />

      <PInterceptEditor v-model="draft" :detail="detail" :check="check" :busy="busy" @forward="forward" @drop="drop" />
    </div>
  </div>
</template>

<style scoped>
.p-intercept {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-intercept__body {
  flex: 1;
  min-height: 0;
  display: flex;
}
</style>
