<script setup lang="ts">
/**
 * A goal for the team: what to look into, who takes part, the model they
 * share, whether they ask before calls that send something and, if the
 * user wants one, a token limit. The first
 * goal with a provider needs the user's word that what the agents read
 * goes there.
 */

import { useLocalStorage } from '@vueuse/core'
import { computed, onMounted, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import { useProvidersStore } from '@/stores/providers'
import { useTeamStore } from '@/stores/team'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { modelName } from '@/utils/agent/models'
import PTeamFace from './PTeamFace.vue'

const LIMITS = [
  { value: '0', label: 'No token limit' },
  { value: '200000', label: 'Up to 200k tokens' },
  { value: '1000000', label: 'Up to 1M tokens' },
  { value: '5000000', label: 'Up to 5M tokens' },
]

const emit = defineEmits<{ started: [id: number] }>()

const team = useTeamStore()
const providers = useProvidersStore()
const ui = useUiStore()
const workspace = useWorkspaceStore()

const goal = ref<string>('')
const left = ref<Set<number>>(new Set())
const choice = ref<string>('')
const pace = ref<string>('ask')
const limit = ref<string>('0')
const busy = ref<boolean>(false)
const agreed = useLocalStorage<number[]>('phantom.team.sharing', [])

const crew = computed(() => team.agents.filter((agent) => agent.enabled))
const going = computed(() => crew.value.filter((agent) => !left.value.has(agent.id)))
const options = computed(() => providers.items.filter((item) => item.enabled).flatMap((provider) => {
  const known = providers.models[provider.id] ?? []
  const ids = [...new Set([...(provider.model ? [provider.model] : []), ...known.map((model) => model.id)])]

  return ids.map((id) => ({ value: `${provider.id}|${id}`, label: modelName(known.find((model) => model.id === id), id) ?? id }))
}))
const provider = computed(() => providers.byId(Number(choice.value.split('|')[0])))
const trusted = computed<boolean>(() => Boolean(provider.value && agreed.value.includes(provider.value.id)))
const able = computed<boolean>(() => goal.value.trim().length > 2 && Boolean(provider.value) && going.value.some((agent) => agent.duty === 'researcher') && !busy.value)

watch(options, (list) => {
  if (!list.some((item) => item.value === choice.value)) {
    choice.value = list[0]?.value ?? ''
  }
}, { immediate: true })

onMounted(async () => {
  await providers.load()
  providers.items.filter((item) => item.enabled).forEach((item) => void providers.discover(item.id).catch(() => undefined))
})

function toggle(id: number): void {
  const next = new Set(left.value)

  if (!next.delete(id)) {
    next.add(id)
  }

  left.value = next
}

async function start(): Promise<void> {
  if (!able.value || !provider.value) {
    return
  }

  busy.value = true

  try {
    const run = await team.start({
      goal: goal.value.trim(), provider_id: provider.value.id, model: choice.value.slice(choice.value.indexOf('|') + 1), agents: going.value.map((agent) => agent.id),
      unattended: pace.value === 'go', token_limit: Number(limit.value) || null, confirm_sharing: true,
    })

    agreed.value = [...new Set([...agreed.value, provider.value.id])]
    goal.value = ''
    emit('started', run.id)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="p-goal" @submit.prevent="start">
    <div class="p-goal__box">
      <textarea v-model="goal" rows="3" aria-label="What should the team look into?" placeholder="Can one customer see another customer's orders?" autofocus @keydown.ctrl.enter.prevent="start" @keydown.meta.enter.prevent="start" />

      <div class="p-goal__crew" role="group" aria-label="Who takes part">
        <button v-for="agent in crew" :key="agent.id" type="button" :aria-pressed="!left.has(agent.id)" @click="toggle(agent.id)"><PTeamFace :icon="agent.icon" :size="24" />{{ agent.name }}</button>
        <RouterLink :to="{ path: '/settings', query: { section: 'ai', tab: 'agents' } }" aria-label="Set up the agents" title="Set up the agents"><PIcon name="settings" :size="15" /></RouterLink>
      </div>

      <footer>
        <PSelect v-if="options.length" v-model="choice" :options="options" label="Model" />
        <RouterLink v-else class="p-goal__connect" :to="{ path: '/settings', query: { section: 'ai', new: 'standard' } }">Connect a model first</RouterLink>
        <PSelect v-model="pace" :options="[{ value: 'ask', label: 'Ask me before sending' }, { value: 'go', label: 'Just get on with it' }]" label="Approvals" />
        <PSelect v-model="limit" :options="LIMITS" label="Token limit" />
        <PButton variant="primary" type="submit" :disabled="!able">{{ trusted || !provider ? 'Send them in' : 'Agree and send them in' }}</PButton>
      </footer>
    </div>
    <p v-if="provider && !trusted">What they read, requests included, goes to {{ provider.display_name }}. Credentials stay masked unless you allowed them.</p>
    <p v-else-if="pace === 'go'">{{ workspace.current?.scope_enabled ? 'They stay in scope either way. They just stop asking nicely.' : 'Scope is off, so name the site in your goal. Nobody will stop to ask.' }}</p>
  </form>
</template>

<style scoped>
.p-goal__box {
  border-radius: 20px;
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: box-shadow var(--dur) var(--ease);
}

.p-goal__box:focus-within {
  box-shadow: inset 0 0 0 1px var(--line-strong), 0 0 0 4px var(--hover);
}

.p-goal textarea {
  display: block;
  width: 100%;
  min-height: 92px;
  padding: 20px 22px 8px;
  border: 0;
  background: none;
  font: inherit;
  font-size: 17px;
  line-height: 1.5;
  letter-spacing: -0.01em;
  color: var(--fg);
  resize: none;
  outline: none;
  field-sizing: content;
}

.p-goal textarea::placeholder {
  color: var(--fg-faint);
}

.p-goal__crew {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  padding: 6px 16px 14px;
}

.p-goal__crew button {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 34px;
  padding: 0 14px 0 5px;
  border-radius: 12px;
  font-size: 13px;
}

.p-goal__crew button:hover,
.p-goal__crew a:hover {
  background: var(--hover);
}

.p-goal__crew [aria-pressed='false'] {
  opacity: 0.4;
  text-decoration: line-through;
}

.p-goal__crew a {
  display: grid;
  place-items: center;
  width: 34px;
  height: 34px;
  border-radius: 12px;
  color: var(--fg-faint);
}

.p-goal footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 12px 12px 12px 18px;
  box-shadow: inset 0 1px 0 var(--line);
}

.p-goal footer > :deep(button) {
  height: 38px;
  margin-left: auto;
  padding-inline: 18px;
  border-radius: 11px;
}

.p-goal footer > :deep(.p-select) {
  max-width: 220px;
}

.p-goal__connect {
  font-size: 13px;
  text-decoration: underline;
  text-underline-offset: 3px;
}

.p-goal > p {
  margin: 10px 0 0 22px;
  font-size: 13px;
  color: var(--fg-faint);
}
</style>
