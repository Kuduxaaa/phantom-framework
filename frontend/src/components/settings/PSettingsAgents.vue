<script setup lang="ts">
/**
 * What AI agents connected over MCP receive from captured data, and
 * whether they may ask to reveal secrets for a single call. Saved on the
 * backend as soon as it changes; agents cannot change it themselves.
 */

import { computed } from 'vue'
import PChoiceList, { type Choice } from '@/components/molecules/PChoiceList.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import type { McpRedactionMode } from '@/api/types'
import { t } from '@/i18n'
import { useRedactionStore } from '@/stores/redaction'

const choices = computed<Choice<McpRedactionMode>[]>(() => [
  { value: 'redact', title: t('connections.agentsPolicy.maskTitle'), text: t('connections.agentsPolicy.maskText'), recommended: true },
  { value: 'reveal', title: t('connections.agentsPolicy.shareTitle'), text: t('connections.agentsPolicy.shareText'), caution: true },
])

const redaction = useRedactionStore()

const mode = computed<McpRedactionMode>({
  get: () => redaction.policy?.mcp.mode ?? 'redact',
  set: (value) => {
    if (redaction.policy) {
      void redaction.save(
        { mcp: { ...redaction.policy.mcp, mode: value } },
        value === 'redact' ? t('connections.agentsPolicy.nowMasked') : t('connections.agentsPolicy.nowCaptured'),
      )
    }
  },
})

const allowReveal = computed<boolean>({
  get: () => redaction.policy?.mcp.allow_reveal_argument ?? false,
  set: (value) => {
    if (redaction.policy) {
      void redaction.save(
        { mcp: { ...redaction.policy.mcp, allow_reveal_argument: value } },
        value ? t('connections.agentsPolicy.revealOn') : t('connections.agentsPolicy.revealOff'),
      )
    }
  },
})
</script>

<template>
  <PSettingsCard icon="layers" :title="t('connections.agentsPolicy.title')" :text="t('connections.agentsPolicy.text')">
    <PChoiceList v-model="mode" :choices="choices" :label="t('connections.agentsPolicy.receive')" :disabled="redaction.saving" />

    <div v-if="mode === 'redact'" class="p-agents__reveal">
      <div>
        <strong>{{ t('connections.agentsPolicy.revealTitle') }}</strong>
        <i18n-t keypath="connections.agentsPolicy.revealText" tag="span">
          <template #code><code>reveal_secrets: true</code></template>
        </i18n-t>
      </div>
      <PToggle v-model="allowReveal" :disabled="redaction.saving" :aria-label="t('connections.agentsPolicy.revealTitle')" />
    </div>
  </PSettingsCard>
</template>

<style scoped>
.p-agents__reveal {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 4px 2px 0;
}

.p-agents__reveal div {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-agents__reveal strong {
  font-size: var(--t-base);
  font-weight: 500;
}

.p-agents__reveal span {
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-agents__reveal code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
}
</style>
