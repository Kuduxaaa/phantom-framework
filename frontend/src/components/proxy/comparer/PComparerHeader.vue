<script setup lang="ts">
/**
 * Top row of the Comparer: which comparison is open, the view switch
 * (Split, Unified, Bytes) and the save actions.
 *
 * The working comparison offers "Save as…"; a saved one shows its title,
 * pin and note, "Details…" to edit them, and a way back to the working
 * comparison. `view` is bound with `v-model`.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { ComparerView } from '@/api/comparerTypes'
import { useComparerStore } from '@/stores/comparer'
import { VIEWS, comparisonTitle } from '@/utils/comparerOptions'

const emit = defineEmits<{
  save: []
  edit: []
}>()

const view = defineModel<ComparerView>('view', { required: true })

const comparer = useComparerStore()

const isSaved = computed<boolean>(() => Boolean(comparer.current?.saved))
const heading = computed<string>(() => comparisonTitle(comparer.current))
const canSave = computed<boolean>(() => Boolean(comparer.left || comparer.right || comparer.current?.left || comparer.current?.right))
</script>

<template>
  <div class="p-cmp-head">
    <div class="p-cmp-head__title">
      <PIcon name="layers" :size="14" />
      <span class="p-cmp-head__name" :class="{ 'is-working': !isSaved }">{{ heading }}</span>
      <PIcon v-if="comparer.current?.pinned" name="dot" :size="10" class="p-cmp-head__pin" />
      <span v-if="comparer.current?.note" class="p-cmp-head__note" :title="comparer.current.note">{{ comparer.current.note }}</span>
    </div>

    <div class="p-cmp-head__views" role="tablist" aria-label="Diff view">
      <button
        v-for="item in VIEWS"
        :key="item.id"
        type="button"
        role="tab"
        :aria-selected="view === item.id"
        :class="{ 'is-active': view === item.id }"
        @click="view = item.id"
      >
        {{ item.label }}
      </button>
    </div>

    <button v-if="isSaved" type="button" class="p-cmp-head__action" @click="comparer.open(null)">Working comparison</button>
    <button v-if="isSaved" type="button" class="p-cmp-head__action" @click="emit('edit')">Details…</button>
    <button type="button" class="p-cmp-head__action is-primary" :disabled="!canSave" @click="emit('save')">Save as…</button>
  </div>
</template>

<style scoped>
.p-cmp-head {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.p-cmp-head__title {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--fg-faint);
}

.p-cmp-head__name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-cmp-head__name.is-working {
  font-weight: 500;
  color: var(--fg-muted);
}

.p-cmp-head__pin {
  flex-shrink: 0;
  color: var(--fg);
}

.p-cmp-head__note {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-cmp-head__views {
  display: flex;
  gap: 2px;
  padding: 3px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-cmp-head__views button {
  height: 24px;
  padding: 0 11px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur) var(--ease);
}

.p-cmp-head__views button.is-active {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: 0 0 0 1px var(--line-strong);
}

.p-cmp-head__action {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-cmp-head__action:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-cmp-head__action.is-primary {
  color: var(--fg);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-cmp-head__action:disabled {
  opacity: 0.45;
}
</style>
