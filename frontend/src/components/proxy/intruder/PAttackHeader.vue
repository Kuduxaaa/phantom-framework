<script setup lang="ts">
/**
 * Top of an attack: its name (renamed in place), status and endpoint,
 * the lifecycle controls, and a quiet row of figures (sent of total,
 * rate, errors, matched) over a progress bar. Start is disabled with the
 * backend's reasons when the estimate says it cannot start. Delete asks
 * in place.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { Attack, AttackEstimate } from '@/api/intruderTypes'
import { useIntruderStore } from '@/stores/intruder'
import { useUiStore } from '@/stores/ui'

interface Props {
  attack:   Attack
  estimate: AttackEstimate | null
  ready:    () => Promise<string | null>
}

const props = defineProps<Props>()

const intruder = useIntruderStore()
const ui = useUiStore()

const name = ref<string>(props.attack.name)
const confirming = ref<boolean>(false)
const starting = ref<boolean>(false)

watch(() => props.attack.name, (value) => (name.value = value))

const percent = computed<number>(() => (props.attack.total ? Math.min(100, (props.attack.sent / props.attack.total) * 100) : 0))
const ended = computed<boolean>(() => !['draft', 'running', 'paused'].includes(props.attack.status))
const startBlocked = computed<string | null>(() => props.estimate && !props.estimate.can_start ? props.estimate.problems.join(' · ') || 'Cannot start yet' : null)

async function rename(): Promise<void> {
  const value = name.value.trim()

  if (!value || value === props.attack.name) {
    name.value = props.attack.name

    return
  }

  try {
    await intruder.update(props.attack.id, { name: value })
  } catch (error) {
    ui.fail(error)
    name.value = props.attack.name
  }
}

/**
 * Start with what the setup shows: the last edits are saved first, and
 * nothing is sent when they are not.
 */
async function start(): Promise<void> {
  starting.value = true

  try {
    const problem = await props.ready()

    if (problem) {
      ui.notify(problem, 'danger')
    } else {
      await intruder.control(props.attack.id, 'start')
    }
  } finally {
    starting.value = false
  }
}

function act(action: 'pause' | 'resume' | 'cancel'): void {
  void intruder.control(props.attack.id, action)
}
</script>

<template>
  <header class="p-attack-head">
    <div class="p-attack-head__top">
      <div class="p-attack-head__title">
        <input v-model="name" class="p-attack-head__name" spellcheck="false" aria-label="Attack name" @keydown.enter="($event.target as HTMLInputElement).blur()" @blur="rename" />
        <p>
          <span class="p-attack-head__status" :class="`is-${attack.status}`">{{ attack.status }}</span>
          <span class="p-attack-head__endpoint">{{ attack.scheme }}://{{ attack.host }}:{{ attack.port }}</span>
          <span v-if="attack.actor === 'agent'" class="p-attack-head__agent">by an agent</span>
        </p>
      </div>

      <div v-if="confirming" class="p-attack-head__actions">
        <span class="p-attack-head__confirm">Delete this attack and its results?</span>
        <PButton variant="ghost" @click="confirming = false">Keep</PButton>
        <button type="button" class="p-attack-head__danger" @click="intruder.remove(attack.id)">Delete</button>
      </div>

      <div v-else class="p-attack-head__actions">
        <PButton variant="ghost" @click="confirming = true">Delete</PButton>
        <PButton v-if="attack.status === 'running'" variant="secondary" @click="act('pause')"><template #icon><PIcon name="pause" :size="12" /></template>Pause</PButton>
        <PButton v-if="attack.status === 'running' || attack.status === 'paused'" variant="ghost" @click="act('cancel')"><template #icon><PIcon name="stop" :size="12" /></template>Cancel</PButton>
        <PButton v-if="ended" variant="secondary" title="Opens a new draft with the same request, payloads and options" @click="intruder.again(attack)"><template #icon><PIcon name="refresh" :size="12" /></template>Run again…</PButton>
        <PButton v-if="attack.status === 'paused'" variant="primary" :disabled="attack.active" @click="act('resume')"><template #icon><PIcon name="play" :size="12" /></template>Resume</PButton>
        <span v-if="attack.status === 'draft'" :title="startBlocked ?? 'Send the requests'">
          <PButton variant="primary" :disabled="Boolean(startBlocked) || !estimate || starting" @click="start"><template #icon><PIcon name="play" :size="12" /></template>Start</PButton>
        </span>
      </div>
    </div>

    <div v-if="attack.status !== 'draft'" class="p-attack-head__pulse">
      <span><b>{{ attack.sent.toLocaleString() }}</b> of {{ attack.total.toLocaleString() }} done</span>
      <span v-if="attack.rate"><b>{{ attack.rate.toFixed(1) }}</b>/s</span>
      <span :class="{ 'is-err': attack.errors }"><b>{{ attack.errors.toLocaleString() }}</b> errors</span>
      <span :class="{ 'is-hit': attack.matched }"><b>{{ attack.matched.toLocaleString() }}</b> matched</span>
      <span v-if="attack.error" class="p-attack-head__reason">{{ attack.error }}</span>
    </div>

    <div v-if="attack.status !== 'draft'" class="p-attack-head__bar" :class="{ 'is-live': attack.status === 'running' }">
      <span :style="{ width: `${percent}%` }" />
    </div>
  </header>
</template>

<style scoped src="./attack-header.css"></style>
