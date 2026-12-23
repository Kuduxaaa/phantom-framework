<script setup lang="ts">
/**
 * Consecutive tool activity of an agent turn as one compact group,
 * collapsed by default: a summary chip ("Used 3 tools", or what runs
 * now with a pulse) that opens to one row per step. A single step is
 * shown as its row directly.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { Message } from '@/api/bridgeTypes'
import { duration, toolSteps, toolSummary } from '@/utils/agent/tools'
import { maskText } from '@/utils/secrets'
import PAgentToolStep from './PAgentToolStep.vue'
import './agent-tools.css'

interface Props {
  messages: Message[]
  live:     boolean
}

const props = defineProps<Props>()

const open = ref<boolean>(false)

const steps = computed(() => toolSteps(props.messages, props.live))
const summary = computed(() => toolSummary(steps.value))
const total = computed<string>(() => duration(steps.value.reduce<number | null>((sum, step) => (step.durationMs === null ? sum : (sum ?? 0) + step.durationMs), null)))
const regionId = computed<string>(() => `p-tools-${props.messages[0]?.id ?? 0}`)
</script>

<template>
  <div class="p-turn p-tools" :class="{ 'is-open': open, 'is-single': steps.length === 1 }">
    <PAgentToolStep v-if="steps.length === 1" :step="steps[0]!" />

    <template v-else>
      <button
        type="button"
        class="p-tools__chip"
        :class="{ 'is-running': summary.running, 'is-failed': summary.failed }"
        :aria-expanded="open"
        :aria-controls="regionId"
        @click="open = !open"
      >
        <span class="p-tools__dot" aria-hidden="true" />
        <span class="p-tools__text">{{ maskText(summary.text) }}</span>
        <span v-if="total && !summary.running" class="p-tools__total">{{ total }}</span>
        <PIcon class="p-tools__chev" name="chevron-right" :size="12" />
      </button>

      <div v-show="open" :id="regionId" class="p-tools__list" role="list">
        <PAgentToolStep v-for="step in steps" :key="step.key" :step="step" role="listitem" />
      </div>
    </template>
  </div>
</template>
