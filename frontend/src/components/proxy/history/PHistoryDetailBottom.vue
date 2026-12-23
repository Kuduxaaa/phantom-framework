<script setup lang="ts">
/**
 * The request detail below the history table, at full width: the
 * summary row across the top and the request and the response side by
 * side under it. Its height is set by the divider above it, in the
 * pane's grid; it closes with its close button.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PProxyDetail from './PProxyDetail.vue'
import { useProxyStore } from '@/stores/proxy'
import type { ProxyEntry } from '@/types'

interface Props {
  request:   ProxyEntry
  noteFocus: number
}

defineProps<Props>()

const emit = defineEmits<{ repeat: [send: boolean] }>()

const tagsOpen = defineModel<boolean>('tagsOpen', { default: false })

const proxy = useProxyStore()
</script>

<template>
  <section class="p-below" aria-label="Request detail">
    <button type="button" class="p-below__close" aria-label="Close request panel" @click="proxy.clearSelection()">
      <PIcon name="close" :size="14" />
    </button>

    <PProxyDetail
      v-model:tags-open="tagsOpen"
      layout="bottom"
      :request="request"
      :note-focus="noteFocus"
      @repeat="(send: boolean) => emit('repeat', send)"
    />
  </section>
</template>

<style scoped>
.p-below {
  position: relative;
  min-width: 0;
  min-height: 0;
  display: flex;
  animation: p-below-in 220ms var(--ease-out);
}

.p-below__close {
  position: absolute;
  top: 8px;
  right: 10px;
  z-index: 3;
  width: 28px;
  height: 28px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-below__close:hover {
  color: var(--fg);
  background: var(--hover);
}

@keyframes p-below-in {
  from {
    opacity: 0;
    transform: translateY(8px);
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-below {
    animation: none;
  }
}
</style>
