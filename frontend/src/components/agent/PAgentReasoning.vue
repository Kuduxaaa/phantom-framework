<script setup lang="ts">
/**
 * A model's visible reasoning, streamed before its answer: open while
 * it streams ("Thinking", the newest lines in a short faint window that
 * follows them), collapsed once done ("Thought for 9 s") and reopened
 * on demand. Never part of the answer.
 */

import { computed, nextTick, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { Message } from '@/api/bridgeTypes'
import { t } from '@/i18n'
import { duration } from '@/utils/agent/tools'
import { maskText } from '@/utils/secrets'
import './agent-tools.css'

interface Props {
  message: Message
  text:    string
}

const props = defineProps<Props>()

const chosen = ref<boolean | null>(null)
const body = ref<HTMLElement | null>(null)

const open = computed<boolean>(() => chosen.value ?? props.message.streaming)
const regionId = computed<string>(() => `p-think-${props.message.id}`)

const label = computed<string>(() => {
  if (props.message.streaming) {
    return t('agent.reasoning.thinking')
  }

  const start = Date.parse(props.message.created_at ?? '')
  const end = Date.parse(props.message.completed_at ?? '')
  const took = Number.isNaN(start) || Number.isNaN(end) ? '' : duration(Math.max(0, end - start))

  return took ? t('agent.reasoning.thoughtFor', { time: took }) : t('agent.reasoning.thought')
})

watch(() => props.text.length, async () => {
  await nextTick()

  if (body.value && props.message.streaming && chosen.value === null) {
    body.value.scrollTop = body.value.scrollHeight
  }
})
</script>

<template>
  <div class="p-turn p-think" :class="{ 'is-open': open, 'is-streaming': message.streaming }">
    <button type="button" class="p-think__toggle" :aria-expanded="open" :aria-controls="regionId" @click="chosen = !open">
      <span class="p-tools__dot" aria-hidden="true" />
      <span>{{ label }}</span>
      <PIcon class="p-tools__chev" name="chevron-right" :size="12" />
    </button>

    <div v-show="open" :id="regionId" ref="body" class="p-think__body">{{ maskText(text) }}</div>
  </div>
</template>
