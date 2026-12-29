<script setup lang="ts">
/**
 * Intercept toolbar: the interception switch (independent of starting and
 * stopping the proxy), what to hold, the rules button with the number of
 * active rules, and Forward all while anything is held.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { InterceptOptionKey } from '@/composables/useInterceptQueue'
import { useInterceptStore } from '@/stores/intercept'
import { useProxyStore } from '@/stores/proxy'

const emit = defineEmits<{
  toggle:       [key: InterceptOptionKey]
  rules:        []
  'release-all': []
}>()

const intercept = useInterceptStore()
const proxy = useProxyStore()

const HOLD_OPTIONS: { key: Exclude<InterceptOptionKey, 'enabled'>; label: string }[] = [
  { key: 'requests',      label: 'Requests' },
  { key: 'responses',     label: 'Responses' },
  { key: 'in_scope_only', label: 'In scope only' },
  { key: 'block_out_of_scope', label: 'Block out of scope' },
]

const activeRules = computed<number>(() => intercept.options?.rules?.filter((rule) => rule.enabled).length ?? 0)
</script>

<template>
  <div class="p-intercept__toolbar">
    <div class="p-intercept__chips" role="group" aria-label="What to hold">
      <button
        v-for="option in HOLD_OPTIONS"
        :key="option.key"
        type="button"
        class="p-intercept__chip"
        :class="{ 'is-on': intercept.options?.[option.key] }"
        :aria-pressed="Boolean(intercept.options?.[option.key])"
        :disabled="!intercept.options"
        @click="emit('toggle', option.key)"
      >
        <PIcon v-if="intercept.options?.[option.key]" name="check" :size="12" />
        {{ option.label }}
      </button>
    </div>

    <button type="button" class="p-intercept__chip" :disabled="!intercept.options" @click="emit('rules')">
      <PIcon name="filter" :size="12" />
      Rules
      <span v-if="activeRules" class="p-intercept__rules-count">
        {{ activeRules }}
      </span>
    </button>

    <span class="p-intercept__spacer" />

    <span v-if="!proxy.capturingHere && intercept.enabled" class="p-intercept__warn">Start capture to hold traffic</span>

    <PButton v-if="intercept.held.length" variant="secondary" @click="emit('release-all')">
      Forward all <span class="p-intercept__count">{{ intercept.held.length }}</span>
    </PButton>
  </div>
</template>

<style scoped>
.p-intercept__toolbar {
  display: flex;
  align-items: center;
  gap: 12px;
  height: 48px;
  flex-shrink: 0;
  padding: 0 14px;
}

.p-intercept__chips {
  display: flex;
  gap: 6px;
}

.p-intercept__chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition:
    background-color var(--dur) var(--ease),
    box-shadow var(--dur) var(--ease),
    color var(--dur) var(--ease);
}

.p-intercept__chip:hover:not(:disabled) {
  background: var(--hover);
  color: var(--fg);
}

.p-intercept__chip.is-on {
  background: var(--active);
  color: var(--fg);
}

.p-intercept__rules-count {
  min-width: 18px;
  height: 18px;
  padding: 0 5px;
  border-radius: var(--r-3);
  background: var(--accent-soft);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.p-intercept__spacer {
  flex: 1;
}

.p-intercept__warn {
  font-size: var(--t-base);
  color: var(--warn);
}

.p-intercept__count {
  min-width: 20px;
  height: 18px;
  padding: 0 6px;
  border-radius: var(--r-3);
  background: var(--accent-solid);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--on-solid);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

@media (max-width: 639.98px) {
  .p-intercept__toolbar {
    overflow-x: auto;
    scrollbar-width: none;
    padding: 0 12px;
  }

  .p-intercept__toolbar > * {
    flex-shrink: 0;
    white-space: nowrap;
  }
}
</style>
