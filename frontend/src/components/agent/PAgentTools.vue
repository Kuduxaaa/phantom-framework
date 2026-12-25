<script setup lang="ts">
/**
 * Consecutive tool activity of an agent turn as one compact group: a
 * summary chip ("Used 3 tools", or what runs now with a pulse) that opens
 * to one row per step. While the agent works the newest steps show by
 * themselves, so what it sends is seen as it is sent; once it is done the
 * group closes unless the user chose otherwise. A single step is shown
 * as its row directly.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { tn } from '@/i18n'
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

const NEWEST = 6

const chosen = ref<boolean | null>(null)
const all = ref<boolean>(false)

const steps = computed(() => toolSteps(props.messages, props.live))
const open = computed<boolean>(() => chosen.value ?? props.live)
const following = computed<boolean>(() => props.live && !all.value)
const shown = computed(() => (following.value ? steps.value.slice(-NEWEST) : steps.value))
const earlier = computed<number>(() => steps.value.length - shown.value.length)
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
        @click="chosen = !open"
      >
        <span class="p-tools__dot" aria-hidden="true" />
        <span class="p-tools__text">{{ maskText(summary.text) }}</span>
        <span v-if="total && !summary.running" class="p-tools__total">{{ total }}</span>
        <PIcon class="p-tools__chev" name="chevron-right" :size="12" />
      </button>

      <div v-show="open" :id="regionId" class="p-tools__list" role="list">
        <button v-if="earlier" type="button" class="p-tools__earlier" @click="all = true">{{ tn('agent.tools.earlier', earlier) }}</button>
        <PAgentToolStep v-for="step in shown" :key="step.key" :step="step" role="listitem" />
      </div>
    </template>
  </div>
</template>
