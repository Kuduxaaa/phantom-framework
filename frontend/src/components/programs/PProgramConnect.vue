<script setup lang="ts">
/**
 * Connect a bounty platform: the API username and the token, and which
 * platform unless the place already says it.
 * The platform is asked first, so a refused token is never kept, and
 * the programs are read right after.
 */

import { computed, ref, watch } from 'vue'
import type { BountyProvider } from '@/api/bountyTypes'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import { t } from '@/i18n'
import { useBountyStore } from '@/stores/bounty'
import { useUiStore } from '@/stores/ui'
import { PLATFORMS } from '@/utils/bounty'

const props = defineProps<{ provider?: BountyProvider }>()

const emit = defineEmits<{ connected: []; cancel: [] }>()

const bounty = useBountyStore()
const ui = useUiStore()

const provider = ref<BountyProvider>(props.provider ?? 'hackerone')
const username = ref<string>('')
const token = ref<string>('')
const working = ref<boolean>(false)
const problem = ref<string>('')

const platform = computed(() => PLATFORMS.find((item) => item.value === provider.value)!)
const ready = computed<boolean>(() => Boolean(username.value.trim() && token.value.trim()) && !working.value)

watch(provider, () => {
  problem.value = ''
})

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
    <PSegmented v-if="!props.provider" v-model="provider" :options="PLATFORMS" label="Platform" />

    <div class="p-connect__fields">
      <PFormField :label="platform.username"><PInput v-model="username" autocomplete="off" spellcheck="false" autofocus /></PFormField>
      <PFormField :label="platform.token"><PInput v-model="token" type="password" autocomplete="new-password" /></PFormField>
    </div>

    <p v-if="problem" class="p-connect__problem" role="alert">{{ problem }}</p>

    <footer>
      <p>{{ platform.where }} {{ t('settings.programs.safe') }}</p>
      <PButton variant="ghost" size="md" @click="emit('cancel')">{{ t('settings.programs.cancel') }}</PButton>
      <PButton type="submit" variant="primary" size="md" :disabled="!ready">{{ working ? t('settings.programs.checking') : t('settings.programs.connect') }}</PButton>
    </footer>
  </form>
</template>

<style scoped>
.p-connect {
  display: grid;
  gap: 16px;
  justify-items: start;
}

.p-connect > :not(:first-child),
.p-connect__fields {
  width: 100%;
}

.p-connect__fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 12px;
}

.p-connect__problem {
  margin: 0;
  font-size: var(--t-base);
  color: var(--err);
}

.p-connect footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.p-connect footer p {
  flex: 1 1 240px;
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-faint);
}
</style>
