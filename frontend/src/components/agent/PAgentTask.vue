<script setup lang="ts">
/**
 * A task of the conversation: what was asked, its state and progress in
 * one mono line with a thin bar while it runs, the plan the agent shared
 * as a checklist (each step with its state, so what it is about to do is
 * visible first), the result when done, and the user's controls (pause,
 * resume, cancel) while it is open.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { PlanState, PlanStep, Task } from '@/api/bridgeTypes'
import { t } from '@/i18n'
import { isOpenTask, taskLine } from '@/utils/agent/activity'
import { maskText } from '@/utils/secrets'
import PAgentRefChip from './PAgentRefChip.vue'
import './agent-work.css'

interface Props {
  task: Task
}

const props = defineProps<Props>()

const emit = defineEmits<{ pause: []; resume: []; cancel: [] }>()

const open = computed<boolean>(() => isOpenTask(props.task))
const plan = computed<PlanStep[]>(() => props.task.progress?.plan ?? [])

const STEP_ICONS: Record<PlanState, 'dot' | 'play' | 'check' | 'arrow-right' | 'close'> = {
  pending: 'dot', running: 'play', done: 'check', skipped: 'arrow-right', failed: 'close',
}

const percent = computed<number | null>(() => (typeof props.task.progress?.percent === 'number' ? Math.min(100, Math.max(0, props.task.progress.percent)) : null))
</script>

<template>
  <div class="p-turn p-task" role="status" :aria-label="t('agent.task.aria', { action: task.action, line: taskLine(task) })">
    <div class="p-task__row">
      <PIcon :name="open ? 'clock' : task.state === 'completed' ? 'check' : 'close'" :size="12" />
      <span v-if="task.action !== 'reply'" class="p-task__action">{{ maskText(task.action) }}</span>
      <span class="p-task__state" :class="{ 'is-failed': task.state === 'failed' }">{{ maskText(taskLine(task)) }}</span>

      <span v-if="open" class="p-task__controls">
        <button v-if="task.state === 'paused'" type="button" class="p-task__control" :title="t('agent.task.resume')" :aria-label="t('agent.task.resumeLabel')" @click="emit('resume')"><PIcon name="play" :size="12" /></button>
        <button v-else type="button" class="p-task__control" :title="t('agent.task.pause')" :aria-label="t('agent.task.pauseLabel')" @click="emit('pause')"><PIcon name="pause" :size="12" /></button>
        <button type="button" class="p-task__control" :title="t('agent.task.cancel')" :aria-label="t('agent.task.cancelLabel')" @click="emit('cancel')"><PIcon name="stop" :size="12" /></button>
      </span>
    </div>

    <div v-if="task.state === 'running' && percent !== null" class="p-task__bar" role="progressbar" :aria-valuenow="percent" aria-valuemin="0" aria-valuemax="100">
      <span :style="{ width: `${percent}%` }" />
    </div>

    <ol v-if="plan.length" class="p-task__plan" :aria-label="t('agent.task.plan')">
      <li v-for="(step, index) in plan" :key="index" :data-state="step.state">
        <PIcon :name="STEP_ICONS[step.state]" :size="11" />
        <span>{{ maskText(step.title) }}</span>
        <span class="sr-only">{{ t(`agent.task.step.${step.state}`) }}</span>
      </li>
    </ol>

    <p v-if="task.state === 'completed' && task.result_text" class="p-task__result">{{ maskText(task.result_text) }}</p>

    <div v-if="task.result_refs.length" class="p-turn__refs">
      <PAgentRefChip v-for="item in task.result_refs" :key="`${item.kind}:${item.id}`" :item="item" />
    </div>
  </div>
</template>
