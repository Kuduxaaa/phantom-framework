<script setup lang="ts">
/**
 * What opens under a heading: its height and opacity ease in and out,
 * and closed content is taken off the page.
 */

interface Props {
  open: boolean
}

defineProps<Props>()
</script>

<template>
  <Transition name="p-unfold">
    <div v-if="open" class="p-unfold">
      <div><slot /></div>
    </div>
  </Transition>
</template>

<style scoped>
.p-unfold {
  display: grid;
  grid-template-rows: minmax(0, 1fr);
}

.p-unfold > div {
  min-width: 0;
  min-height: 0;
}

.p-unfold-enter-active,
.p-unfold-leave-active {
  transition:
    grid-template-rows var(--dur-slow) var(--ease-out),
    opacity var(--dur) var(--ease);
}

.p-unfold-enter-active > div,
.p-unfold-leave-active > div {
  overflow: hidden;
}

.p-unfold-enter-from,
.p-unfold-leave-to {
  grid-template-rows: minmax(0, 0fr);
  opacity: 0;
}
</style>
