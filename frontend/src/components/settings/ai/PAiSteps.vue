<script setup lang="ts">
/**
 * What needs the user now: a red dot, the title with a one-line
 * description, and the action that settles it.
 */

import PButton from '@/components/atoms/PButton.vue'
import { t } from '@/i18n'
import type { AttentionStep } from '@/utils/connections/nextSteps'
import './ai.css'

interface Props {
  steps: AttentionStep[]
}

defineProps<Props>()

const emit = defineEmits<{ run: [step: AttentionStep] }>()
</script>

<template>
  <ul class="p-ai-steps__list" :aria-label="t('ai.attention.needsYou')">
    <li v-for="step in steps" :key="step.key" class="p-ai-step">
      <i class="p-ai-step__mark" aria-hidden="true" />

      <div class="p-ai-step__text">
        <strong>{{ step.title }}</strong>
        <span :title="step.text">{{ step.text }}</span>
      </div>

      <PButton variant="secondary" size="sm" @click="emit('run', step)">{{ step.label }}</PButton>
    </li>
  </ul>
</template>
