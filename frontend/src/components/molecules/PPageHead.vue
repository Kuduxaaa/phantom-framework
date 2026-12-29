<script setup lang="ts">
/**
 * Head of a list page: its name, a line under it, and its actions on the
 * right. The `tabs` slot goes above, for a page that shares its entry in
 * the sidebar with others.
 */

interface Props {
  title: string
  hint?: string
}

defineProps<Props>()
</script>

<template>
  <header class="p-page-head">
    <slot name="tabs" />
    <div class="p-page-head__row">
      <div>
        <h1>{{ title }}</h1>
        <p v-if="hint">{{ hint }}</p>
      </div>
      <div class="p-page-head__actions"><slot /></div>
    </div>
  </header>
</template>

<style scoped>
.p-page-head {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 20px;
}

.p-page-head__row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  width: 100%;
}

.p-page-head h1 {
  margin: 0;
  font-size: var(--title);
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.25;
}

.p-page-head p {
  margin: 4px 0 0;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-page-head__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
</style>
