<script setup lang="ts">
/**
 * An approval request. While it waits it is one short row: the
 * operation in plain words, what it is called with, and Approve, Deny
 * and Always allow this tool (every other tool still asks). With
 * `stop` it also offers to deny and end the agent's work.
 * Details unfolds the arguments, what it touches, the grant it relies
 * on, the workspace scope it would act in and when it lapses. Only the user
 * decides. Decided and expired requests stay as a quiet line.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { Approval } from '@/api/bridgeTypes'
import { t } from '@/i18n'
import { approvalCard, approvalChange, argumentLine, scopeSummary } from '@/utils/agent/approvals'
import { useWorkspaceStore } from '@/stores/workspace'
import { pretty, toolLabel } from '@/utils/agent/tools'
import { maskText } from '@/utils/secrets'
import PAgentRefChip from './PAgentRefChip.vue'
import './agent-work.css'

interface Props {
  approval: Approval | undefined
  fallback: string
  always?:  boolean
  stop?:    boolean
}

const props = withDefaults(defineProps<Props>(), {
  always: false,
  stop:   false,
})

const emit = defineEmits<{ decide: [decision: 'approve' | 'deny']; always: []; stop: [] }>()

const busy = ref<boolean>(false)
const open = ref<boolean>(false)
const workspace = useWorkspaceStore()

const scope = computed<string | null>(() => scopeSummary(workspace.current))

const card = computed(() => (props.approval ? approvalCard(props.approval) : null))
const change = computed(() => approvalChange(card.value?.reason ?? null))
const title = computed<string>(() => (card.value ? toolLabel(card.value.operation) : ''))

const summary = computed<string>(() => argumentLine(change.value.args) ?? change.value.text ?? card.value?.operation ?? '')

function decide(decision: 'approve' | 'deny'): void {
  hold()
  emit('decide', decision)
}

function allowAlways(): void {
  hold()
  emit('always')
}

function stopAll(): void {
  hold()
  emit('decide', 'deny')
  emit('stop')
}

/**
 * Ignore further clicks while the decision is on its way.
 */
function hold(): void {
  busy.value = true
  window.setTimeout(() => (busy.value = false), 1200)
}
</script>

<template>
  <section v-if="card?.actionable" class="p-turn p-approval is-pending" role="group" :aria-label="t('agent.approval.aria', { title })">
    <div class="p-approval__line">
      <button type="button" class="p-approval__what" :aria-expanded="open" :title="t(open ? 'agent.approval.less' : 'agent.approval.details')" @click="open = !open">
        <strong>{{ maskText(title) }}</strong>
        <span class="p-approval__summary">{{ maskText(summary) }}</span>
        <PIcon :name="open ? 'chevron-up' : 'chevron-down'" :size="13" />
      </button>

      <span class="p-approval__actions">
        <PButton v-if="stop" variant="ghost" size="sm" :disabled="busy" :title="t('agent.approval.stopHint')" @click="stopAll">{{ t('agent.approval.stop') }}</PButton>
        <PButton variant="ghost" size="sm" :disabled="busy" @click="decide('deny')">{{ t('agent.approval.deny') }}</PButton>
        <PButton v-if="always" variant="ghost" size="sm" :disabled="busy" :title="t('agent.approval.alwaysHint', { title })" @click="allowAlways">{{ t('agent.approval.always') }}</PButton>
        <PButton variant="accent" size="sm" :disabled="busy" @click="decide('approve')">{{ t('agent.approval.approve') }}</PButton>
      </span>
    </div>

    <div v-if="open" class="p-approval__details">
      <pre v-if="change.args" class="p-approval__change" :aria-label="t('agent.approval.changes')">{{ maskText(pretty(change.args)) }}</pre>
      <p v-else-if="change.text" class="p-approval__reason">{{ maskText(change.text) }}</p>

      <dl class="p-approval__facts">
        <template v-if="card.resources.length">
          <dt>{{ t('agent.approval.touches') }}</dt>
          <dd><PAgentRefChip v-for="item in card.resources" :key="`${item.kind}:${item.id}`" :item="item" /></dd>
        </template>
        <template v-if="card.grant">
          <dt>{{ t('agent.approval.grant') }}</dt>
          <dd>{{ card.grant }} <code>{{ card.operation }}</code></dd>
        </template>
        <template v-if="scope">
          <dt>{{ t('agent.approval.scope') }}</dt>
          <dd>{{ scope }}</dd>
        </template>
        <template v-if="card.note">
          <dt>{{ t('agent.approval.note') }}</dt>
          <dd>{{ maskText(card.note) }}</dd>
        </template>
      </dl>
      <p v-if="card.expires" class="p-approval__expires">{{ card.expires }}</p>
    </div>
  </section>

  <section v-else-if="card" class="p-turn p-approval" role="group" :aria-label="t('agent.approval.aria', { title })">
    <span class="p-approval__state">{{ card.stateLabel }}</span>
    <span class="p-approval__done">{{ maskText(title) }}</span>
    <code>{{ maskText(card.operation) }}</code>
  </section>

  <section v-else class="p-turn p-approval" role="group" :aria-label="t('agent.approval.request')">
    <span class="p-approval__state">{{ t('agent.approval.request') }}</span>
    <span class="p-approval__done">{{ maskText(fallback) }}</span>
  </section>
</template>
