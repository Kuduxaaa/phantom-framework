<script setup lang="ts">
/**
 * Connect a bounty platform: which one, the API username and the token.
 * The platform is asked first, so a refused token is never kept, and
 * the programs are read right after.
 */

import { computed, ref } from 'vue'
import type { BountyProvider } from '@/api/bountyTypes'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import { useBountyStore } from '@/stores/bounty'
import { useUiStore } from '@/stores/ui'
import { PLATFORMS } from '@/utils/bounty'

const emit = defineEmits<{ connected: [] }>()

const bounty = useBountyStore()
const ui = useUiStore()

const provider = ref<BountyProvider>('hackerone')
const username = ref<string>('')
const token = ref<string>('')
const working = ref<boolean>(false)
const problem = ref<string>('')

const platform = computed(() => PLATFORMS.find((item) => item.value === provider.value)!)
const ready = computed<boolean>(() => Boolean(username.value.trim() && token.value.trim()) && !working.value)

function pick(value: BountyProvider): void {
  provider.value = value
  problem.value = ''
}

async function submit(): Promise<void> {
  if (!ready.value) {
    return
  }

  working.value = true
  problem.value = ''

  try {
    const account = await bounty.connect({ provider: provider.value, label: platform.value.label, username: username.value.trim(), token: token.value.trim() })

    token.value = ''
    username.value = ''
    emit('connected')
    bounty.sync(account.id).catch(ui.fail)
  } catch (error) {
    problem.value = error instanceof Error ? error.message : 'The platform did not accept these credentials'
  } finally {
    working.value = false
  }
}
</script>

<template>
  <form class="p-connect" @submit.prevent="submit">
    <div class="p-connect__platforms" role="radiogroup" aria-label="Platform">
      <button v-for="item in PLATFORMS" :key="item.value" type="button" role="radio" :aria-checked="item.value === provider" @click="pick(item.value)">{{ item.label }}</button>
    </div>

    <PFormField :label="platform.username"><PInput v-model="username" autocomplete="off" spellcheck="false" /></PFormField>
    <PFormField :label="platform.token" :hint="platform.where"><PInput v-model="token" type="password" autocomplete="new-password" /></PFormField>

    <p v-if="problem" class="p-connect__problem" role="alert">{{ problem }}</p>

    <PButton type="submit" variant="primary" size="md" :disabled="!ready">{{ working ? 'Checking…' : `Connect ${platform.label}` }}</PButton>
    <p class="p-connect__note">The token is encrypted on this machine. Phantom only reads, it never submits anything.</p>
  </form>
</template>

<style scoped>
.p-connect {
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.p-connect__platforms {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}

.p-connect__platforms button {
  height: 44px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: 14px;
  color: var(--fg-subtle);
  transition: background var(--dur-fast) var(--ease);
}

.p-connect__platforms button:hover {
  background: var(--hover);
}

.p-connect__platforms button[aria-checked='true'] {
  box-shadow: inset 0 0 0 1px var(--fg);
  color: var(--fg);
}

.p-connect > .p-button {
  justify-content: center;
}

.p-connect__problem,
.p-connect__note {
  margin: 0;
  font-size: 13px;
  line-height: 1.5;
}

.p-connect__problem {
  color: var(--err);
}

.p-connect__note {
  color: var(--fg-faint);
}
</style>
