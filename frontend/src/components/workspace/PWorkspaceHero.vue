<script setup lang="ts">
/**
 * Top of the overview: what is being tested and the actions that start
 * research.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'

const ui = useUiStore()
const targets = useTargetsStore()

const subject = computed<string>(() => {
  const name = targets.newest?.identifier

  return !name ? '' : targets.items.length > 1 ? `${name} and ${targets.items.length - 1} more` : name
})
</script>

<template>
  <header class="p-workspace-hero">
    <div class="p-workspace-hero__identity">
      <div class="p-workspace-hero__text">
        <h1>Overview</h1>
        <p v-if="subject">
          <span class="p-workspace-hero__domain">{{ subject }}</span>
        </p>
      </div>
    </div>

    <div class="p-workspace-hero__actions">
      <PButton variant="secondary" @click="ui.open('target')">
        <template #icon><PIcon name="plus" :size="12" /></template>
        Add target
      </PButton>
      <PButton variant="primary" @click="ui.open('scan')">
        <template #icon><PIcon name="scan" :size="12" /></template>
        New scan
      </PButton>
    </div>
  </header>
</template>

<style scoped>
.p-workspace-hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  flex-wrap: wrap;
}

.p-workspace-hero__identity {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
}

.p-workspace-hero__text {
  min-width: 0;
}

.p-workspace-hero__text h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: 24px;
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.25;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-workspace-hero__text p {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 6px 0 0;
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-workspace-hero__domain {
  font-family: var(--font-mono);
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-workspace-hero__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

@media (max-width: 639.98px) {
  .p-workspace-hero {
    gap: 14px;
  }

  .p-workspace-hero__identity {
    gap: 12px;
  }

  .p-workspace-hero__text h1 {
    font-size: 22px;
  }

  .p-workspace-hero__actions {
    width: 100%;
  }

  .p-workspace-hero__actions > :last-child {
    margin-left: auto;
  }
}
</style>
