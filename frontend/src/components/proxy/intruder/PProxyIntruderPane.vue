<script setup lang="ts">
/**
 * Intruder, the proxy tool: the open attack's header, then its Setup
 * (template, payloads, matchers, options, estimate) and its Results.
 * A draft opens on Setup; an attack that ran opens on Results. Attacks
 * come from History, the request panel or Repeater ("Send to Intruder"),
 * or start blank here.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PAttackHeader from './PAttackHeader.vue'
import PAttackResults from './PAttackResults.vue'
import PAttackSetup from './PAttackSetup.vue'
import type { FlowDetail } from '@/api/types'
import { useAttackDraft } from '@/composables/useAttackDraft'
import { useIntruderStore } from '@/stores/intruder'
import { useWorkspaceStore } from '@/stores/workspace'
import { BLANK_TEMPLATE } from '@/utils/intruderSteps'

const emit = defineEmits<{
  repeat:   [flow: FlowDetail]
  compared: []
}>()

const intruder = useIntruderStore()
const workspace = useWorkspaceStore()

const hint = computed(() =>
  workspace.current?.scope_enabled
    ? 'Send a request here from History, the request panel or Repeater, mark where payloads go, and compare the responses. Every request stays inside your scope and its rate limits.'
    : 'Send a request here from History, the request panel or Repeater, mark where payloads go, and compare the responses. Scope is off, so requests can reach any host — turn it on in Overview to confine them. Rate limits still apply.',
)

const attack = computed(() => intruder.current)
const draft = useAttackDraft(attack)
const tab = ref<'setup' | 'results'>('setup')

watch(() => [attack.value?.id, attack.value?.status === 'draft'] as const, ([id, isDraft], previous) => {
  if (id !== undefined && (id !== previous?.[0] || isDraft !== previous?.[1])) {
    tab.value = isDraft ? 'setup' : 'results'
  }
}, { immediate: true })

watch(() => intruder.attacks.length, () => {
  if (intruder.activeId === null && intruder.attacks[0]) {
    intruder.activeId = intruder.attacks[0].id
  }
}, { immediate: true })

watch(() => intruder.activeId, (id) => {
  if (id !== null && intruder.current?.id !== id) {
    void intruder.open(id)
  }
}, { immediate: true })

function blank(): void {
  void intruder.create({ scheme: 'https', host: 'example.com', port: 443, template: BLANK_TEMPLATE })
}

function copy(): void {
  const current = attack.value

  if (current) {
    void intruder.create({
      name: `${current.name} (copy)`, scheme: current.scheme === 'http' ? 'http' : 'https', host: current.host, port: current.port,
      template: current.template, strategy: current.strategy, payload_sets: current.payload_sets, matchers: current.matchers, options: current.options,
    })
  }
}
</script>

<template>
  <div class="p-intruder">
    <template v-if="attack">
      <PAttackHeader :attack="attack" :estimate="draft.estimate.value" />

      <nav class="p-intruder__tabs" aria-label="Attack">
        <button type="button" :class="{ 'is-on': tab === 'setup' }" @click="tab = 'setup'">Setup</button>
        <button type="button" :class="{ 'is-on': tab === 'results' }" :disabled="attack.status === 'draft'" @click="tab = 'results'">
          Results <span v-if="attack.sent">{{ attack.sent.toLocaleString() }}</span>
        </button>
        <span class="p-intruder__saved">{{ draft.saveState.value === 'saving' ? 'Saving…' : draft.saveState.value === 'saved' ? 'Saved' : '' }}</span>
      </nav>

      <PAttackSetup v-if="tab === 'setup'" :state="draft" @copy="copy" />
      <PAttackResults v-else :attack="attack" @repeat="(flow: FlowDetail) => emit('repeat', flow)" @compared="emit('compared')" />
    </template>

    <div v-else-if="intruder.activeId !== null" class="p-intruder__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>

    <PEmptyTorii
      v-else
      title="Intruder"
      :hint="hint"
    >
      <template #action>
        <PButton variant="accent" @click="blank"><template #icon><PIcon name="plus" :size="12" /></template>Blank attack</PButton>
      </template>
    </PEmptyTorii>
  </div>
</template>

<style scoped>
.p-intruder {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-intruder__tabs {
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 8px 16px 0;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-intruder__tabs button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 12px;
  font-size: 13px;
  font-weight: 500;
  color: var(--fg-subtle);
  box-shadow: inset 0 -2px 0 transparent;
  transition: color var(--dur-fast) var(--ease), box-shadow var(--dur) var(--ease);
}

.p-intruder__tabs button.is-on {
  color: var(--fg);
  box-shadow: inset 0 -2px 0 var(--accent);
}

.p-intruder__tabs button:disabled {
  opacity: 0.4;
}

.p-intruder__tabs button span {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
}

.p-intruder__saved {
  margin-left: auto;
  font-size: 11.5px;
  color: var(--fg-faint);
}

.p-intruder__loading {
  display: grid;
  gap: 12px;
  padding: 24px;
}

.p-intruder__loading span {
  height: 140px;
  border-radius: var(--r-3);
}
</style>
