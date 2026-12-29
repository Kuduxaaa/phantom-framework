<script setup lang="ts">
/**
 * One section of the signature builder: a faint uppercase title, an
 * optional one-line hint and actions, and its fields. Fields inside use
 * `.p-bfield` (label above control) and `.p-bgrid` (a responsive grid;
 * `.p-bgrid.is-meta` is the identity row, with the name widest).
 */

interface Props {
  title: string
  hint?: string
}

withDefaults(defineProps<Props>(), {
  hint: '',
})
</script>

<template>
  <section class="p-bcard">
    <header>
      <div>
        <h2>{{ title }}</h2>
        <p v-if="hint">{{ hint }}</p>
      </div>
      <slot name="actions" />
    </header>

    <slot />
  </section>
</template>

<style scoped>
.p-bcard {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: 18px 20px 20px;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-bcard header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
}

.p-bcard h2 {
  margin: 0;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-bcard header p {
  margin: 4px 0 0;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-bcard :deep(.p-bgrid) {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: 14px 16px;
}

.p-bcard :deep(.p-bgrid.is-meta) {
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.8fr) minmax(0, 0.6fr) minmax(0, 1fr);
}

@container (max-width: 860px) {
  .p-bcard :deep(.p-bgrid.is-meta) {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.p-bcard :deep(.p-bfield) {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.p-bcard :deep(.p-bfield > span) {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-bcard :deep(.p-bfield input:not([type='checkbox'])),
.p-bcard :deep(.p-bfield textarea),
.p-bcard :deep(.p-bfield select) {
  width: 100%;
  min-height: 32px;
  padding: 6px 10px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  font: inherit;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-bcard :deep(.p-bfield textarea) {
  min-height: 72px;
  resize: vertical;
  line-height: 1.55;
}

.p-bcard :deep(.p-bfield .is-mono) {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-bcard :deep(.p-bfield input:focus),
.p-bcard :deep(.p-bfield textarea:focus),
.p-bcard :deep(.p-bfield select:focus) {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-bcard :deep(.p-bfield > .p-segmented) {
  align-self: flex-start;
}

.p-bcard :deep(.p-bfield.is-row) {
  flex-direction: row;
  align-items: center;
  justify-content: space-between;
}

@media (max-width: 639.98px) {
  .p-bcard :deep(.p-bgrid),
  .p-bcard :deep(.p-bgrid.is-meta) {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
