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
    <div class="p-apform__box">
      <PIcon name="globe" :size="18" />
      <input v-model="address" type="url" inputmode="url" aria-label="Address to assess" placeholder="https://example.com" autocomplete="off" autocapitalize="off" spellcheck="false" autofocus>
      <PButton variant="primary" type="submit" :disabled="busy || !host">{{ busy ? 'Starting…' : 'Run autopilot' }}</PButton>
    </div>
    <PTextarea v-model="goal" :rows="2" placeholder="What to look for, in your own words (optional) — e.g. &quot;Focus on auth and IDOR&quot;" aria-label="Goal" />
    <label class="p-apform__unattended">
      <PToggle v-model="unattended" aria-label="Approve test requests on its own" />
      <span>Approve test requests on its own<small>Off, each data-changing test request waits for your yes in the scan&rsquo;s Research tab instead. The run itself still needs no attention.</small></span>
    </label>
    <p v-if="error" class="p-apform__error" role="alert">{{ error }}</p>
    <p v-else>Maps the address, tests it with the research stage on, verifies what it finds on its own, and writes a report — never leaving its scope.</p>
  </form>
</template>

<style scoped>
.p-apform {
  container-type: inline-size;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-apform__box {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 10px 10px 20px;
  border-radius: var(--r-4);
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: box-shadow var(--dur) var(--ease);
}

.p-apform__box:focus-within {
  box-shadow: inset 0 0 0 1px var(--line-strong), 0 0 0 4px var(--hover);
}

.p-apform__box > svg {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-apform input {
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

.p-apform input::placeholder {
  color: var(--fg-faint);
}

.p-apform__box > :deep(button) {
  flex-shrink: 0;
  height: 40px;
  padding-inline: 18px;
  border-radius: var(--r-3);
}

.p-apform p {
  margin: 0 0 0 20px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-apform__error {
  color: var(--err);
}

.p-apform__unattended {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  margin: 0 0 0 20px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-apform__unattended > :first-child {
  flex-shrink: 0;
  margin-top: 1px;
}

.p-apform__unattended small {
  display: block;
  margin-top: 3px;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-subtle);
}

@container (max-width: 620px) {
  .p-apform__box {
    flex-wrap: wrap;
    padding: 8px 12px 12px 16px;
  }

  .p-apform input {
    flex-basis: calc(100% - 40px);
  }

  .p-apform__box > :deep(button) {
    margin-left: auto;
  }
}
</style>
