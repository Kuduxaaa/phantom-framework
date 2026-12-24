<script setup lang="ts">
/**
 * The workspace's attacks in the proxy sidebar, like Repeater tabs: a status
 * dot (pulsing while running), the name, and progress. Picking one opens
 * it in Intruder; each row has a right-click menu (`PIntruderItem`).
 */

import { useIntruderStore } from '@/stores/intruder'
import PIntruderItem from './PIntruderItem.vue'

const emit = defineEmits<{ pick: [id: number] }>()

const intruder = useIntruderStore()
</script>

<template>
  <div class="p-intruder-list">
    <PIntruderItem v-for="attack in intruder.attacks.slice(0, 12)" :key="attack.id" :attack="attack" @pick="(id: number) => emit('pick', id)" />
  </div>
</template>

<style scoped>
.p-intruder-list {
  display: flex;
  flex-direction: column;
  gap: 1px;
}
</style>
