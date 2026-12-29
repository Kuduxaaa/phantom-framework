<script setup lang="ts">
/**
 * The exact request of a past send, shown in place of the draft while
 * that send is open. It is read-only; the draft is kept and comes back
 * with Back, or is replaced by this request with Edit this request.
 */

import PMessageView from '@/components/proxy/message/PMessageView.vue'
import type { SendRead } from '@/api/repeaterTypes'
import { changeText } from '@/utils/repeater'

interface Props {
  send:    SendRead
  changes: string[] | null | undefined
}

defineProps<Props>()

const emit = defineEmits<{ restore: []; back: [] }>()
</script>

<template>
  <section>
    <PMessageView :head="send.raw" :label="`Request of send #${send.id}`" />

    <footer class="p-sent__foot">
      <span>{{ changeText({ changes }) }}</span>
      <button type="button" @click="emit('back')">Back to my draft</button>
      <button type="button" @click="emit('restore')">Edit this request</button>
    </footer>
  </section>
</template>

<style scoped>
.p-sent__foot {
  display: flex;
  align-items: center;
  gap: 6px;
  min-height: 45px;
  padding: 8px 10px 8px 14px;
  border-top: 1px solid var(--line-soft);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-sent__foot span {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-sent__foot button {
  height: 26px;
  padding: 0 9px;
  border-radius: var(--r-2);
  font-weight: 500;
  white-space: nowrap;
  color: var(--fg-subtle);
}

.p-sent__foot button:hover {
  color: var(--fg);
  background: var(--hover);
}
</style>
