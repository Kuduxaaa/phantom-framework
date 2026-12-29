<script setup lang="ts">
/**
 * Two-icon switch for where a table's detail opens: below the table
 * (Bottom) or beside it (Right). The pressed icon is the layout shown;
 * when the room forces Bottom over a chosen Right, the Right icon keeps
 * a small mark and the tooltips say why.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PTooltip from '@/components/atoms/PTooltip.vue'
import type { DetailLayout, EffectiveLayout } from '@/utils/detailLayout'

interface Props {
  effective: EffectiveLayout
  shortcut?: string
}

const props = withDefaults(defineProps<Props>(), {
  shortcut: 'Alt L',
})

const chosen = defineModel<DetailLayout>({ required: true })

const FORCED_NOTE = ' (shown below while the agent panel is open in a narrow window)'

const options = computed(() => [
  { id: 'bottom' as const, icon: 'panel-bottom' as const, label: 'Detail below the table' },
  { id: 'right' as const, icon: 'inspector' as const, label: `Detail beside the table${props.effective.forced ? FORCED_NOTE : ''}` },
])
</script>

<template>
  <div class="p-layout-switch" role="radiogroup" aria-label="Detail layout">
    <PTooltip v-for="option in options" :key="option.id" :label="option.label" :shortcut="shortcut" position="bottom">
      <button
        type="button"
        role="radio"
        class="p-layout-switch__option"
        :class="{ 'is-on': effective.layout === option.id, 'is-chosen': effective.forced && chosen === option.id }"
        :aria-checked="chosen === option.id"
        :aria-label="option.label"
        @click="chosen = option.id"
      >
        <PIcon :name="option.icon" :size="14" />
      </button>
    </PTooltip>
  </div>
</template>

<style scoped>
.p-layout-switch {
  display: inline-flex;
  gap: 2px;
}

.p-layout-switch__option {
  position: relative;
  width: 28px;
  height: 28px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur) var(--ease);
}

.p-layout-switch__option:hover {
  color: var(--fg-muted);
}

.p-layout-switch__option.is-on {
  color: var(--fg);
  background: var(--active);
}

.p-layout-switch__option.is-chosen::after {
  content: '';
  position: absolute;
  top: 3px;
  right: 3px;
  width: 4px;
  height: 4px;
  border-radius: 50%;
  background: var(--accent);
}

.p-layout-switch__option:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}
</style>
