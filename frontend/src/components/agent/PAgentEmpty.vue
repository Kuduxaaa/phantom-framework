<script setup lang="ts">
/**
 * No agent works here yet: connect a model on the spot
 * (`PModelConnect`), or go to Settings for a token when an external
 * agent should do the work. Once connected, the conversation starts here.
 */

import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PToriiMark from '@/components/atoms/PToriiMark.vue'
import { useModelConnect } from '@/composables/useModelConnect'
import { t } from '@/i18n'
import { useAgentRosterStore } from '@/stores/agentRoster'
import PModelConnect from './PModelConnect.vue'

interface Props {
  compact?: boolean
}

withDefaults(defineProps<Props>(), {
  compact: false,
})

const router = useRouter()
const roster = useAgentRosterStore()
const connect = useModelConnect()

async function submit(): Promise<void> {
  if (await connect.submit()) {
    await roster.load()
  }
}
</script>

<template>
  <section class="p-agent-empty" :class="{ 'is-compact': compact }">
    <PToriiMark v-if="!compact" :size="34" class="p-agent-empty__mark" />
    <h2>{{ connect.picked.value ? t('welcome.agent.connectTitle', { name: connect.form.preset.value?.label ?? '' }) : t('agent.empty.title') }}</h2>
    <p>{{ connect.picked.value ? t('welcome.agent.connectLead') : t('agent.empty.body') }}</p>

    <form class="p-agent-empty__connect" @submit.prevent="submit">
      <PModelConnect :connect="connect" />

      <div v-if="connect.picked.value" class="p-agent-empty__actions">
        <PButton variant="ghost" type="button" @click="connect.clear()">{{ t('common.actions.back') }}</PButton>
        <PButton variant="primary" type="submit" :disabled="!connect.ready.value">{{ t(connect.saving.value ? 'common.states.saving' : 'welcome.actions.connect') }}</PButton>
      </div>
    </form>

    <p v-if="!connect.picked.value" class="p-agent-empty__other">
      {{ t('welcome.agent.other') }}
      <button type="button" @click="router.push({ path: '/settings', query: { section: 'tokens', new: '1' } })">{{ t('welcome.agent.otherAction') }}</button>
    </p>
  </section>
</template>

<style scoped>
.p-agent-empty {
  width: 100%;
  max-width: 560px;
  max-height: 100%;
  overflow-y: auto;
  margin: auto;
  padding: 24px 28px;
  animation: p-agent-empty-in var(--dur-slow) var(--ease-out);
}

.p-agent-empty.is-compact {
  margin-top: 0;
  padding: 24px 18px;
}

.p-agent-empty__mark {
  display: block;
  margin: 0 auto 18px;
}

.p-agent-empty h2 {
  margin: 0;
  font-size: var(--t-3xl);
  font-weight: 600;
  letter-spacing: -0.03em;
  text-align: center;
  color: var(--fg);
}

.p-agent-empty:not(.is-compact) > p {
  text-align: center;
}

.p-agent-empty.is-compact h2 {
  text-align: left;
  font-size: var(--t-lg);
}

.p-agent-empty p {
  margin: 8px 0 0;
  font-size: var(--t-base);
  line-height: 1.6;
  color: var(--fg-subtle);
}

.p-agent-empty__connect {
  margin-top: 28px;
}

.p-agent-empty__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 24px;
}

.p-agent-empty .p-agent-empty__other {
  margin-top: 20px;
}

.p-agent-empty__other button {
  font-weight: 500;
  color: var(--fg);
  text-decoration: underline;
  text-decoration-color: var(--line-strong);
  text-underline-offset: 3px;
}

@keyframes p-agent-empty-in {
  from {
    opacity: 0;
    transform: translateY(6px);
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-agent-empty {
    animation: none;
  }
}
</style>
