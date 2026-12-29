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
  { value: 'full', label: 'Full look' },
  { value: 'public', label: 'Stay quiet' },
]

const hint = computed<string>(() => (mode.value === 'full'
  ? 'We knock on the door, then ask the neighbours.'
  : 'We only ask the neighbours. The host never hears about it.'))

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
    <div class="p-rform__box">
      <PIcon name="globe" :size="18" />
      <input v-model="host" aria-label="Host to look up" placeholder="example.com" autocomplete="off" autocapitalize="off" spellcheck="false" autofocus>
      <PSegmented v-model="mode" :options="MODES" label="How to look" />
      <PButton variant="primary" type="submit" :disabled="busy || !host.trim()">Look it up</PButton>
    </div>
    <p>{{ hint }}</p>
  </form>
</template>

<style scoped>
.p-rform {
  container-type: inline-size;
}

.p-rform__box {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 10px 10px 20px;
  border-radius: var(--r-4);
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: box-shadow var(--dur) var(--ease);
}

.p-rform__box:focus-within {
  box-shadow: inset 0 0 0 1px var(--line-strong), 0 0 0 4px var(--hover);
}

.p-rform__box > svg {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-rform input {
  flex: 1;
  min-width: 0;
  height: 44px;
  border: 0;
  background: none;
  font-size: var(--t-lg);
  letter-spacing: -0.01em;
  color: var(--fg);
  outline: none;
}

.p-rform input::placeholder {
  color: var(--fg-faint);
}

.p-rform__box > :deep(button) {
  flex-shrink: 0;
  height: 40px;
  padding-inline: 18px;
  border-radius: var(--r-3);
}

.p-rform p {
  margin: 10px 0 0 20px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

@container (max-width: 620px) {
  .p-rform__box {
    flex-wrap: wrap;
    padding: 8px 12px 12px 16px;
  }

  .p-rform input {
    flex-basis: calc(100% - 40px);
  }

  .p-rform__box > :deep(button) {
    margin-left: auto;
  }
}
</style>
