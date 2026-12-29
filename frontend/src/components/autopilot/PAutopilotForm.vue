<script setup lang="ts">
/**
 * One field for an address and, optionally, what to look for. Starting
 * composes on the same checks a scan started by hand goes through: the
 * target is resolved or made from the address, and out-of-scope or
 * wildcard addresses are refused there, not here.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { useAutopilotStore } from '@/stores/autopilot'
import { useTargetsStore } from '@/stores/targets'
import { hostOfUrl, startUrl } from '@/utils/scanForm'

const emit = defineEmits<{ started: [id: number] }>()

const autopilot = useAutopilotStore()
const targets = useTargetsStore()

const address = ref<string>('')
const goal = ref<string>('')
const unattended = ref<boolean>(true)
const busy = ref<boolean>(false)
const error = ref<string | null>(null)

const host = computed<string>(() => hostOfUrl(address.value))

async function start(): Promise<void> {
  if (!host.value || busy.value) {
    return
  }

  busy.value = true
  error.value = null

  try {
    const url = startUrl(address.value)
    const target = targets.named(host.value) ?? await targets.create({ identifier: host.value, target_type: 'WEB' })
    const run = await autopilot.start(target.id, url, goal.value.trim(), unattended.value)

    address.value = ''
    goal.value = ''
    emit('started', run.id)
  } catch (thrown) {
    error.value = thrown instanceof Error ? thrown.message : 'Something went wrong'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="p-apform" @submit.prevent="start">
    <div class="p-start">
      <PIcon name="globe" :size="15" />
      <input v-model="address" type="url" inputmode="url" aria-label="Address to assess" placeholder="https://example.com" autocomplete="off" autocapitalize="off" spellcheck="false" autofocus>
      <PButton variant="primary" size="md" type="submit" :disabled="busy || !host">{{ busy ? 'Starting…' : 'Run autopilot' }}</PButton>
    </div>
    <PTextarea v-model="goal" :rows="2" placeholder="What to look for, optional. For example: focus on sign-in and access between accounts" aria-label="Goal" />
    <label class="p-apform__unattended">
      <PToggle v-model="unattended" aria-label="Approve test requests on its own" />
      <span>Approve test requests on its own<small>When off, each request that changes data waits for your approval in the scan&rsquo;s Research tab.</small></span>
    </label>
    <p v-if="error" class="p-apform__error" role="alert">{{ error }}</p>
  </form>
</template>

<style scoped>
.p-apform {
  container-type: inline-size;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.p-apform > * {
  max-width: var(--page-text);
}

.p-apform__error {
  margin: 0;
  font-size: var(--t-base);
  color: var(--err);
}

.p-apform__unattended {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-apform__unattended > :first-child {
  flex-shrink: 0;
  margin-top: 1px;
}

.p-apform__unattended small {
  display: block;
  margin-top: 2px;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-faint);
}
</style>
