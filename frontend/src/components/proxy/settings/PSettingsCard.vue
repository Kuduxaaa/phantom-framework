<script setup lang="ts">
/**
 * One card of the proxy settings page: a title and a short
 * description on top (none where the page already says it), the card's
 * content in the default slot below.
 */

import type { IconName } from '@/components/icons/icon-paths'

interface Props {
  icon?:  IconName
  title?: string
  text?:  string
}

defineProps<Props>()
</script>

<template>
  <section class="p-settings-card">
    <header v-if="title" class="p-settings-card__head">
      <div>
        <h2>{{ title }}</h2>
        <p>{{ text }}</p>
      </div>
    </header>

    <slot />
  </section>
</template>

<style scoped>
.p-settings-card {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: 8px 0 28px;
}

.p-settings-card + .p-settings-card {
  padding-top: 28px;
  box-shadow: inset 0 1px 0 var(--line-soft);
}

.p-settings-card__head {
  display: flex;
  gap: 14px;
}

.p-settings-card__head h2 {
  margin: 0;
  font-family: var(--font-display);
  font-size: var(--t-lg);
  font-weight: 500;
}

.p-settings-card__head p {
  margin: 4px 0 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
  text-wrap: pretty;
}
</style>
