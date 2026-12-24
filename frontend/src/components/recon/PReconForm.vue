<script setup lang="ts">
/**
 * One field for a host and how to look at it: with requests to the host,
 * or from public records only. Says who is asked before anything is.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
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
  { value: 'full', label: 'Full' },
  { value: 'public', label: 'Public records only' },
]

const hint = computed<string>(() => (mode.value === 'full'
  ? 'Checks ports, pages and TLS on the host, and asks public records.'
  : 'Sends nothing to the host.') + ' The DNS, crt.sh, rdap.org and web.archive.org are told a public name.')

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
    <div class="p-rform__field">
      <PInput v-model="host" aria-label="Host to look up" placeholder="example.com" autocomplete="off" autocapitalize="off" spellcheck="false" autofocus />
      <PButton variant="primary" type="submit" :disabled="busy || !host.trim()">Look up</PButton>
    </div>
    <div class="p-rform__how">
      <PSegmented v-model="mode" :options="MODES" label="How to look" />
      <p>{{ hint }}</p>
    </div>
  </form>
</template>

<style scoped>
.p-rform {
  container-type: inline-size;
  padding: 24px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
}

.p-rform__field {
  display: flex;
  gap: 10px;
}

.p-rform__field :deep(.p-input),
.p-rform__field :deep(button) {
  height: 44px;
}

.p-rform__field :deep(.p-input) {
  font-size: 15px;
}

.p-rform__field :deep(button) {
  flex-shrink: 0;
  padding-inline: 20px;
}

.p-rform__how {
  display: flex;
  align-items: center;
  gap: 14px;
  margin-top: 14px;
}

.p-rform__how > :first-child {
  flex-shrink: 0;
}

.p-rform p {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--fg-faint);
}

@container (max-width: 640px) {
  .p-rform__how {
    flex-direction: column;
    align-items: flex-start;
    gap: 10px;
  }
}
</style>
