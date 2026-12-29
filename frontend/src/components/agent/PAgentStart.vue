<script setup lang="ts">
/**
 * The start of a new conversation. On the Agent page: the mark and one
 * question, centred over the composer. In the panel (`compact`), where
 * the user is looking at something: the question, what to know about the
 * agent, and what it will see of this window.
 */

import { computed } from 'vue'
import { Translation } from 'vue-i18n'
import type { AgentRead } from '@/api/connectionsTypes'
import PToriiMark from '@/components/atoms/PToriiMark.vue'
import { t } from '@/i18n'
import { useWorkspaceContextStore } from '@/stores/workspaceContext'
import { contextPieces, seesOnlyAgent } from '@/utils/agent/contextSummary'
import PAgentStartNote from './PAgentStartNote.vue'

interface Props {
  agent:    AgentRead | undefined
  compact?: boolean
}

withDefaults(defineProps<Props>(), {
  compact: false,
})

const context = useWorkspaceContextStore()

const sees = computed<string>(() => contextPieces(context.context).join(' · '))
const self = computed<boolean>(() => seesOnlyAgent(context.context))
</script>

<template>
  <section class="p-start" :class="{ 'is-compact': compact }">
    <PToriiMark v-if="!compact" :size="34" />
    <h1>{{ t('agent.start.question') }}</h1>

    <template v-if="compact">
      <p><PAgentStartNote :agent="agent" /></p>
      <Translation v-if="self" keypath="agent.start.seesSelf" tag="p">
        <template #code><code>[[</code></template>
      </Translation>
      <Translation v-else keypath="agent.start.sees" tag="p">
        <template #what><b>{{ sees }}</b></template>
        <template #code><code>[[</code></template>
      </Translation>
    </template>
  </section>
</template>

<style scoped>
.p-start {
  text-align: center;
  animation: p-start-in var(--dur-slow) var(--ease-out);
}

.p-start > svg {
  display: block;
  margin: 0 auto 18px;
}

.p-start h1 {
  margin: 0;
  font-size: var(--t-4xl);
  font-weight: 600;
  line-height: 1.2;
  letter-spacing: -0.035em;
  color: var(--fg);
}

.p-start.is-compact {
  margin-top: 24px;
  text-align: left;
}

.p-start.is-compact h1 {
  font-size: var(--t-xl);
  letter-spacing: -0.02em;
}

.p-start p {
  margin: 8px 0 0;
  font-size: var(--t-base);
  line-height: 1.6;
  color: var(--fg-subtle);
}

.p-start b,
.p-start code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

@keyframes p-start-in {
  from {
    opacity: 0;
    transform: translateY(6px);
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-start {
    animation: none;
  }
}

@media (max-width: 639.98px) {
  .p-start:not(.is-compact) h1 {
    font-size: var(--t-3xl);
  }
}
</style>
