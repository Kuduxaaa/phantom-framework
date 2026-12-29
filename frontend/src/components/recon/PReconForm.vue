<script setup lang="ts">
/**
 * One field for a host and how to look at it: with requests to the host,
 * or from public records only.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import { useReconStore } from '@/stores/recon'
import { useUiStore } from '@/stores/ui'

const emit = defineEmits<{ started: [id: number] }>()

const recon = useReconStore()
const ui = useUiStore()

const host = ref<string>('')
const mode = ref<'full' | 'public'>('full')
const busy = ref<boolean>(false)

const MODES: { value: 'full' | 'public'; label: string }[] = [
  { value: 'full', label: 'Send requests' },
  { value: 'public', label: 'Public records only' },
]

const hint = computed<string>(() => (mode.value === 'full'
  ? 'Reads public records and sends requests to the host itself.'
  : 'Nothing is sent to the host.'))

async function start(): Promise<void> {
  if (!host.value.trim() || busy.value) {
    return
  }

  busy.value = true

  try {
    emit('started', (await recon.start(host.value.trim(), mode.value === 'full')).id)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="p-rform" @submit.prevent="start">
    <div class="p-start">
      <PIcon name="globe" :size="15" />
      <input v-model="host" aria-label="Host to look up" placeholder="example.com" autocomplete="off" autocapitalize="off" spellcheck="false" autofocus>
      <PSegmented v-model="mode" :options="MODES" label="How to look" />
      <PButton variant="primary" size="md" type="submit" :disabled="busy || !host.trim()">Look up</PButton>
    </div>
    <p class="p-start__hint">{{ hint }}</p>
  </form>
</template>

<style scoped>
.p-rform {
  container-type: inline-size;
}
</style>
