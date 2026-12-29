<script setup lang="ts">
/**
 * The states every data table shares, in one place: while the first page
 * loads, skeleton rows (`role="status"`); when loading failed and nothing
 * is shown, the reason and a Retry button (`role="alert"`); when there is
 * nothing, the empty state with its title, hint and `action` slot;
 * otherwise the table itself (default slot). A table that already shows
 * rows keeps them while it reloads, and a reload that fails leaves them
 * in place (the toast says why).
 */

import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { t } from '@/i18n'

interface Props {
  loading:     boolean
  count:       number
  error?:      string | null
  emptyTitle:  string
  emptyHint?:  string
  rows?:       number
  heading?:    'div' | 'h1' | 'h2'
}

withDefaults(defineProps<Props>(), { error: null, emptyHint: undefined, rows: 6, heading: 'div' })

const emit = defineEmits<{ retry: [] }>()
</script>

<template>
  <div v-if="loading && !count" class="p-table-status is-loading" role="status" aria-busy="true" :aria-label="t('shell.table.loading')">
    <span v-for="index in rows" :key="index" class="phantom-skeleton" aria-hidden="true" />
  </div>

  <div v-else-if="error && !count" class="p-table-status is-error" role="alert">
    <PIcon name="close" :size="14" aria-hidden="true" />
    <div class="p-table-status__copy">
      <strong>{{ t('shell.table.failed') }}</strong>
      <span>{{ error }}</span>
    </div>
    <PButton variant="ghost" size="sm" @click="emit('retry')">{{ t('common.actions.retry') }}</PButton>
  </div>

  <PEmptyTorii v-else-if="!count" :as="heading" :title="emptyTitle" :hint="emptyHint">
    <template v-if="$slots.action" #action><slot name="action" /></template>
  </PEmptyTorii>

  <slot v-else />
</template>

<style scoped>
.p-table-status.is-loading {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 14px 4px;
}

.p-table-status.is-loading .phantom-skeleton {
  height: 30px;
  border-radius: var(--r-1);
}

.p-table-status.is-error {
  display: flex;
  align-items: center;
  gap: 12px;
  margin: 16px 0;
  padding: 12px 14px;
  border-radius: var(--r-2);
  background: color-mix(in srgb, var(--err) 9%, transparent);
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--err) 30%, transparent);
  color: var(--err);
}

.p-table-status__copy {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
  color: var(--fg);
  font-size: var(--t-base);
}

.p-table-status__copy span {
  color: var(--fg-muted);
}
</style>
