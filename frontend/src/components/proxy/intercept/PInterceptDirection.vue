<script setup lang="ts">
/**
 * Badge naming the direction of a held item: request or response. `short`
 * writes it as REQ / RES for the queue rows.
 */

interface Props {
  direction: 'request' | 'response'
  short?:    boolean
}

withDefaults(defineProps<Props>(), {
  short: false,
})
</script>

<template>
  <span class="p-intercept__dir" :class="`is-${direction}`">
    <template v-if="short">{{ direction === 'request' ? 'REQ' : 'RES' }}</template>
    <template v-else>{{ direction === 'request' ? 'Request' : 'Response' }}</template>
  </span>
</template>

<style scoped>
.p-intercept__dir {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  height: 20px;
  padding: 0 6px;
  border-radius: 6px;
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 500;
  letter-spacing: 0.04em;
}

.p-intercept__dir.is-request {
  color: var(--accent);
  background: var(--accent-soft);
}

.p-intercept__dir.is-response {
  color: var(--sev-info);
  background: var(--sev-info-bg);
}
</style>
