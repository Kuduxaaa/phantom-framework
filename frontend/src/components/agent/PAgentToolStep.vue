<script setup lang="ts">
/**
 * One tool step: icon by kind, the tool in words, a short target, the
 * duration and a status dot on one line; opening it shows the arguments
 * and the (masked) result in small mono blocks with Copy, each bounded
 * with its own scroll. A call of one of the user's agents opens to what
 * that agent said and did.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PTeamTalk from '@/components/team/PTeamTalk.vue'
import { type MessageKey, t } from '@/i18n'
import { duration, pretty, type ToolStep } from '@/utils/agent/tools'
import { maskText } from '@/utils/secrets'
import { useUiStore } from '@/stores/ui'
import PAgentRefChip from './PAgentRefChip.vue'

interface Props {
  step: ToolStep
}

const props = defineProps<Props>()

const ui = useUiStore()

const open = ref<boolean>(false)

const called = computed<number | null>(() => {
  const found = props.step.name === 'agent_call' ? /"conversation_id":\s*(\d+)/.exec(props.step.args) : null

  return found ? Number(found[1]) : null
})

const args = computed<string>(() => maskText(props.step.args))
const result = computed<string>(() => (props.step.result === null ? '' : maskText(pretty(props.step.result))))
const problem = computed<boolean>(() => props.step.status === 'failed' || props.step.status === 'denied')
const more = computed<boolean>(() => Boolean(args.value || result.value || props.step.refs.length || problem.value))
const took = computed<string>(() => duration(props.step.durationMs))

const STATUS: Record<ToolStep['status'], MessageKey> = {
  running: 'agent.tools.status.running',
  ok:      'agent.tools.status.ok',
  failed:  'agent.tools.status.failed',
  denied:  'agent.tools.status.denied',
  idle:    'agent.tools.status.idle',
}

const dotLabel = computed<string>(() => (props.step.state && props.step.status === 'failed'
  ? t('agent.tools.statusWith', { status: t(STATUS.failed), state: props.step.state })
  : t(STATUS[props.step.status])))

async function copy(text: string, done: MessageKey): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    ui.notify(t(done))
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <div class="p-step" :class="[`is-${step.status}`, { 'is-open': open }]">
    <button
      type="button"
      class="p-step__line"
      :aria-expanded="more ? open : undefined"
      :disabled="!more"
      :title="step.name"
      @click="open = !open"
    >
      <PIcon class="p-step__icon" :name="step.icon" :size="13" />
      <span class="p-step__label">{{ step.label }}</span>
      <span v-if="step.target" class="p-step__target">{{ maskText(step.target) }}</span>
      <span class="p-step__end">
        <span v-if="took" class="p-step__took">{{ took }}</span>
        <span class="p-step__dot" role="img" :aria-label="dotLabel" />
      </span>
    </button>

    <div v-if="open && called !== null" class="p-step__detail"><PTeamTalk :conversation-id="called" /></div>

    <div v-else-if="open" class="p-step__detail">
      <section v-if="args" class="p-step__block">
        <header>
          <span>{{ t('agent.tools.arguments') }}</span>
          <button type="button" class="p-step__copy" :aria-label="t('agent.tools.copyArgs')" @click="copy(args, 'agent.tools.argsCopied')"><PIcon name="copy" :size="12" /></button>
        </header>
        <pre>{{ args }}</pre>
      </section>

      <section v-if="result" class="p-step__block">
        <header>
          <span>{{ step.state && step.state !== 'ok' ? t('agent.tools.resultState', { state: step.state.replace(/_/g, ' ') }) : t('agent.tools.result') }}</span>
          <button type="button" class="p-step__copy" :aria-label="t('agent.tools.copyResult')" @click="copy(result, 'agent.tools.resultDone')"><PIcon name="copy" :size="12" /></button>
        </header>
        <pre>{{ result }}</pre>
      </section>

      <section v-else-if="problem" class="p-step__block">
        <header>
          <span>{{ step.state && step.state !== 'ok' ? t('agent.tools.resultState', { state: step.state.replace(/_/g, ' ') }) : t(STATUS[step.status]) }}</span>
        </header>
        <pre>{{ t('agent.tools.noDetail') }}</pre>
      </section>

      <div v-if="step.refs.length" class="p-step__refs">
        <PAgentRefChip v-for="item in step.refs" :key="`${item.kind}:${item.id}`" :item="item" />
      </div>
    </div>
  </div>
</template>
