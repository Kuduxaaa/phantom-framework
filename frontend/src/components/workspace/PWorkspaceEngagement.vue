<script setup lang="ts">
/**
 * The workspace's engagement rules: whether active testing is allowed, the
 * daily request budget with today's count, the time zone, engagement
 * dates and testing windows, edited as a draft and saved together; and
 * the gate's recent decisions. Whether active work would be refused
 * right now is read from the backend, never guessed here.
 */

import { computed, onBeforeUnmount, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { realtime } from '@/api/realtime'
import { engagementApi } from '@/api/resources'
import type { AuthorizationDecision, Engagement, EngagementRules } from '@/api/types'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { budgetOf, DAYS, editable, newWindow, toggleDay, zones } from '@/utils/engagement'

const ui = useUiStore()
const workspace = useWorkspaceStore()

const current = ref<Engagement | null>(null)
const draft = ref<EngagementRules | null>(null)
const recent = ref<AuthorizationDecision[]>([])
const saving = ref<boolean>(false)
const budget = ref<string>('')

const budgetWrong = computed<boolean>(() => budgetOf(budget.value) === undefined)

const dirty = computed<boolean>(() => current.value !== null && draft.value !== null && JSON.stringify(editable(current.value)) !== JSON.stringify(draft.value))
const usage = computed<number>(() => {
  const today = current.value?.today
  const budget = current.value?.daily_budget

  return today && budget ? Math.min(today.used / budget, 1) : 0
})

let timer: number | undefined

/**
 * Start editing from what is saved.
 */
function edit(engagement: Engagement): void {
  draft.value = editable(engagement)
  budget.value = String(engagement.daily_budget ?? '')
}

async function load(): Promise<void> {
  try {
    const [engagement, decisions] = await Promise.all([engagementApi.get(), engagementApi.decisions(undefined, 8)])

    if (!dirty.value && !budgetWrong.value) {
      edit(engagement)
    }

    current.value = engagement
    recent.value = decisions
  } catch (error) {
    ui.fail(error)
  }
}

async function save(): Promise<void> {
  if (!draft.value || budgetWrong.value) {
    return
  }

  saving.value = true

  try {
    current.value = await engagementApi.update(draft.value)
    edit(current.value)
    ui.notify(t('workspace.engagement.saved', { version: current.value.policy_version }))
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

function budgetInput(event: Event): void {
  const field = event.target as HTMLInputElement

  budget.value = field.value

  const value = budgetOf(field.value)

  if (draft.value && value !== undefined) {
    draft.value.daily_budget = value
  }
}

const stop = realtime.on('engagement.updated', () => {
  void load()
})

watch(() => workspace.ready, () => {
  draft.value = null
  budget.value = ''
  void load()
}, { immediate: true })

timer = window.setInterval(() => void load(), 30_000)

onBeforeUnmount(() => {
  stop()
  window.clearInterval(timer)
})
</script>

<template>
  <section class="p-engagement" :aria-label="t('workspace.engagement.title')">
    <header class="p-block__head">
      <h2>{{ t('workspace.engagement.title') }}</h2>
      <p v-if="current" class="p-engagement__now" :class="current.refused_now ? 'is-refused' : 'is-allowed'" role="status">
        <PIcon :name="current.refused_now ? 'stop' : 'check'" :size="13" />
        {{ current.refused_now ? current.refused_now.message : t('workspace.engagement.allowedNow') }}
      </p>
    </header>

    <div v-if="draft && current" class="p-group">
      <label class="p-group__row">
        <span class="p-group__text">
          <strong>{{ t('workspace.engagement.active') }}</strong>
          <small>{{ t('workspace.engagement.activeHint') }}</small>
        </span>
        <PToggle v-model="draft.active_testing" :aria-label="t('workspace.engagement.active')" />
      </label>

      <div class="p-group__row">
        <div class="p-group__text">
          <strong>{{ t('workspace.engagement.budget') }}</strong>
          <small>{{ t('workspace.engagement.used', { used: current.today.used.toLocaleString() }) }}<template v-if="current.daily_budget"> / {{ current.daily_budget.toLocaleString() }}</template></small>
          <div v-if="current.daily_budget" class="p-engagement__meter" aria-hidden="true"><span :style="{ width: `${usage * 100}%` }" /></div>
          <p v-if="budgetWrong" class="p-engagement__wrong" role="alert">{{ t('workspace.engagement.budgetWrong') }}</p>
        </div>
        <input class="p-field p-engagement__number" type="text" inputmode="numeric" autocomplete="off" :value="budget" :aria-invalid="budgetWrong || undefined" :placeholder="t('workspace.engagement.noLimit')" :aria-label="t('workspace.engagement.budget')" @input="budgetInput" />
      </div>

      <div class="p-group__row">
        <div class="p-group__text"><strong>{{ t('workspace.engagement.dates') }}</strong></div>
        <span class="p-group__control">
          <input v-model="draft.starts_on" class="p-field" type="date" :aria-label="t('workspace.engagement.startsOn')" />
          <span>–</span>
          <input v-model="draft.ends_on" class="p-field" type="date" :aria-label="t('workspace.engagement.endsOn')" />
        </span>
      </div>

      <div class="p-engagement__windows">
        <div class="p-group__row">
          <div class="p-group__text">
            <strong>{{ t('workspace.engagement.windows') }}</strong>
            <small v-if="!draft.windows.length">{{ t('workspace.engagement.anyTime') }}</small>
          </div>
          <PButton variant="secondary" size="sm" @click="draft.windows.push(newWindow())">{{ t('workspace.engagement.addWindow') }}</PButton>
        </div>
        <div v-for="(span, index) in draft.windows" :key="index" class="p-engagement__window">
          <span class="p-engagement__days" role="group" :aria-label="t('workspace.engagement.days')">
            <button
              v-for="day in DAYS"
              :key="day"
              type="button"
              :class="{ 'is-on': span.days.includes(day) }"
              :aria-pressed="span.days.includes(day)"
              @click="draft.windows[index] = toggleDay(span, day)"
            >{{ t(`workspace.engagement.day.${day}`) }}</button>
          </span>
          <input v-model="span.start" class="p-field" type="time" :aria-label="t('workspace.engagement.from')" />
          <span>–</span>
          <input v-model="span.end" class="p-field" type="time" :aria-label="t('workspace.engagement.to')" />
          <button type="button" class="p-engagement__remove" :aria-label="t('workspace.engagement.removeWindow')" @click="draft.windows.splice(index, 1)">
            <PIcon name="close" :size="12" />
          </button>
        </div>
      </div>

      <div class="p-group__row">
        <div class="p-group__text"><strong>{{ t('workspace.engagement.timezone') }}</strong></div>
        <select v-model="draft.timezone" class="p-field p-engagement__select" :aria-label="t('workspace.engagement.timezone')">
          <option v-for="zone in zones(draft.timezone)" :key="zone" :value="zone">{{ zone }}</option>
        </select>
      </div>

      <div v-if="dirty || budgetWrong || saving" class="p-group__foot">
        <PButton variant="ghost" size="sm" :disabled="saving" @click="edit(current)">{{ t('workspace.engagement.discard') }}</PButton>
        <PButton variant="primary" size="sm" :disabled="!dirty || budgetWrong || saving" @click="save">{{ saving ? t('workspace.engagement.saving') : t('workspace.engagement.save') }}</PButton>
      </div>
    </div>
  </section>

  <section v-if="recent.length" class="p-block">
    <header class="p-block__head">
      <h2>{{ t('workspace.engagement.decisions') }}</h2>
      <span v-if="current" class="p-engagement__version">{{ t('workspace.engagement.version', { version: current.policy_version }) }}</span>
    </header>
    <ul class="p-engagement__log">
      <li v-for="item in recent" :key="item.id" :class="`is-${item.outcome}`">
        <PIcon :name="item.outcome === 'refused' ? 'stop' : 'check'" :size="13" />
        <span class="p-engagement__outcome">{{ item.operation }}</span>
        <span class="sr-only">{{ t(`workspace.engagement.outcome.${item.outcome}`) }}</span>
        <span class="p-engagement__host">{{ item.host ?? '—' }}</span>
        <span v-if="item.actor === 'agent'">{{ t('workspace.engagement.agent', { id: item.agent_id ?? '?' }) }}</span>
        <time :datetime="item.created_at">{{ formatDateTime(new Date(item.created_at)) }}</time>
        <small v-if="item.message">{{ item.message }}</small>
      </li>
    </ul>
  </section>
</template>

<style scoped src="./workspace-engagement.css"></style>
