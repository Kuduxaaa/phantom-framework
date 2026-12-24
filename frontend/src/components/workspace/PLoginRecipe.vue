<script setup lang="ts">
/**
 * The login recipe of a test account, in a side panel: the secrets it
 * refers to (`{{name}}`, values write-only), its steps
 * (`PLoginStepEditor`), the headers rebuilt from what the steps took,
 * and how often it signs in again. A recipe can be drafted from
 * captured requests by their History numbers; their credentials move
 * into the secrets. "Save and sign in" runs it and shows what each step
 * met; credentials never land in History.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { sessionProfilesApi } from '@/api/resources'
import type { LoginApply, LoginRead, LoginRunRead, SessionProfile } from '@/api/sessionProfileTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { blankStep, flowIds, recipeOf, toDraft, type StepDraft } from '@/utils/loginRecipe'
import PLoginStepEditor from './PLoginStepEditor.vue'

const props = defineProps<{ profile: SessionProfile }>()

const open = defineModel<boolean>('open', { required: true })

const emit = defineEmits<{ changed: [] }>()

const ui = useUiStore()

const loaded = ref<LoginRead | null>(null)
const secrets = ref<{ name: string; value: string; hint: string; stored: boolean }[]>([])
const steps = ref<StepDraft[]>([blankStep()])
const apply = ref<LoginApply[]>([])
const refresh = ref<string>('')
const drafting = ref<string>('')
const busy = ref<boolean>(false)
const result = ref<LoginRunRead | null>(null)

const unresolved = computed<string[]>(() => loaded.value?.unresolved ?? [])

function fill(read: LoginRead): void {
  loaded.value = read
  secrets.value = read.secrets.map((item) => ({ name: item.name, value: '', hint: item.hint, stored: true }))
  steps.value = read.recipe?.steps.length ? read.recipe.steps.map(toDraft) : [blankStep()]
  apply.value = read.recipe?.apply.map((item) => ({ ...item })) ?? []
  refresh.value = read.recipe?.refresh_minutes ? String(read.recipe.refresh_minutes) : ''
}

async function load(): Promise<void> {
  try {
    fill(await sessionProfilesApi.login(props.profile.id))
  } catch (error) {
    ui.fail(error)
  }
}

async function save(): Promise<boolean> {
  busy.value = true

  try {
    const read = await sessionProfilesApi.saveLogin(props.profile.id, {
      recipe:  steps.value.some((step) => step.url.trim()) ? recipeOf(steps.value.filter((step) => step.url.trim()), apply.value, refresh.value) : null,
      secrets: secrets.value.filter((item) => item.name.trim()).map((item) => ({ name: item.name.trim(), value: item.value.length ? item.value : null })),
    })

    fill(read)
    emit('changed')

    return true
  } catch (error) {
    ui.fail(error)

    return false
  } finally {
    busy.value = false
  }
}

async function saveAndRun(): Promise<void> {
  if (!(await save())) return

  busy.value = true

  try {
    result.value = await sessionProfilesApi.runLogin(props.profile.id)
    ui.notify(result.value.ok ? t('workspace.sessions.login.signedIn', { name: props.profile.name }) : t('workspace.sessions.login.stopped'))
    emit('changed')
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function draft(): Promise<void> {
  const ids = flowIds(drafting.value)

  if (!ids.length) return

  busy.value = true

  try {
    fill(await sessionProfilesApi.draftLogin(props.profile.id, ids))
    drafting.value = ''
    ui.notify(t('workspace.sessions.login.drafted', { count: ids.length }))
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

function move(index: number, by: number): void {
  const list = steps.value
  const [step] = list.splice(index, 1)

  if (step) {
    list.splice(index + by, 0, step)
  }
}

watch(open, (value) => {
  if (value) {
    result.value = null
    void load()
  }
}, { immediate: true })
</script>

<template>
  <PComposer v-model:open="open" :title="t('workspace.sessions.login.title', { name: profile.name })" :description="t('workspace.sessions.login.lead')" size="lg">
    <section class="p-composer-section">
      <h3 class="p-composer-section__title">{{ t('workspace.sessions.login.draftTitle') }}</h3>
      <div class="p-login__draft">
        <input v-model="drafting" :placeholder="t('workspace.sessions.login.draftHint')" :aria-label="t('workspace.sessions.login.draftTitle')" spellcheck="false" @keydown.enter.prevent="draft" />
        <PButton size="sm" variant="ghost" :disabled="busy || !drafting.trim()" @click="draft">{{ t('workspace.sessions.login.draft') }}</PButton>
      </div>
    </section>

    <section class="p-composer-section">
      <h3 class="p-composer-section__title">{{ t('workspace.sessions.login.secrets') }}</h3>
      <p class="p-composer-section__hint">{{ t('workspace.sessions.login.secretsHint') }}</p>
      <div v-for="(secret, at) in secrets" :key="at" class="p-login__pair">
        <input v-model="secret.name" :placeholder="t('workspace.sessions.login.valueName')" :aria-label="t('workspace.sessions.login.valueName')" spellcheck="false" />
        <input v-model="secret.value" type="password" autocomplete="new-password" :placeholder="secret.stored ? `${t('workspace.sessions.keep')}${secret.hint ? ` · …${secret.hint}` : ''}` : t('workspace.sessions.value')" :aria-label="t('workspace.sessions.value')" />
        <button type="button" class="p-login__icon" :aria-label="t('workspace.sessions.login.removeSecret')" @click="secrets.splice(at, 1)"><PIcon name="close" :size="13" /></button>
      </div>
      <button type="button" class="p-login__add" @click="secrets.push({ name: '', value: '', hint: '', stored: false })"><PIcon name="plus" :size="12" /> {{ t('workspace.sessions.login.addSecret') }}</button>
    </section>

    <section class="p-composer-section">
      <h3 class="p-composer-section__title">{{ t('workspace.sessions.login.steps') }}</h3>
      <div class="p-login__steps">
        <PLoginStepEditor
          v-for="(step, index) in steps"
          :key="index"
          :model-value="step"
          @update:model-value="(value: StepDraft) => steps.splice(index, 1, value)"
          :index="index"
          :count="steps.length"
          @remove="steps.splice(index, 1)"
          @up="move(index, -1)"
          @down="move(index, 1)"
        />
      </div>
      <button type="button" class="p-login__add" :disabled="steps.length >= 10" @click="steps.push(blankStep())"><PIcon name="plus" :size="12" /> {{ t('workspace.sessions.login.addStep') }}</button>
    </section>

    <section class="p-composer-section">
      <h3 class="p-composer-section__title">{{ t('workspace.sessions.login.apply') }}</h3>
      <p class="p-composer-section__hint">{{ t('workspace.sessions.login.applyHint') }}</p>
      <div v-for="(item, at) in apply" :key="at" class="p-login__pair">
        <input v-model="item.name" :placeholder="t('workspace.sessions.header')" :aria-label="t('workspace.sessions.header')" spellcheck="false" />
        <input v-model="item.template" placeholder="Bearer {{token}}" :aria-label="t('workspace.sessions.value')" spellcheck="false" />
        <button type="button" class="p-login__icon" :aria-label="t('workspace.sessions.login.removeHeader')" @click="apply.splice(at, 1)"><PIcon name="close" :size="13" /></button>
      </div>
      <button type="button" class="p-login__add" @click="apply.push({ name: '', template: '' })"><PIcon name="plus" :size="12" /> {{ t('workspace.sessions.addHeader') }}</button>

      <label class="p-login__refresh">
        <span>{{ t('workspace.sessions.login.refresh') }}</span>
        <select v-model="refresh">
          <option value="">{{ t('workspace.sessions.login.refreshOff') }}</option>
          <option v-for="minutes in [5, 15, 30, 60, 240, 1440]" :key="minutes" :value="String(minutes)">{{ t('workspace.sessions.login.every', { minutes }) }}</option>
        </select>
      </label>
    </section>

    <p v-if="unresolved.length" class="p-login__warn" role="status">
      <PIcon name="lock" :size="13" /> {{ t('workspace.sessions.login.unresolved', { names: unresolved.join(', ') }) }}
    </p>

    <section v-if="result" class="p-composer-section" aria-live="polite">
      <h3 class="p-composer-section__title">{{ result.ok ? t('workspace.sessions.login.signedInTitle') : t('workspace.sessions.login.stoppedTitle') }}</h3>
      <ol class="p-login__result">
        <li v-for="(step, at) in result.steps" :key="at" :class="{ 'is-error': step.error }">
          <strong>{{ step.name }}</strong>
          <span>{{ step.status ?? '—' }}</span>
          <span v-if="step.flow_id">#{{ step.flow_id }}</span>
          <span v-if="step.extracted.length">{{ t('workspace.sessions.login.took', { names: step.extracted.join(', ') }) }}</span>
          <em v-if="step.error">{{ step.error }}</em>
        </li>
      </ol>
    </section>

    <template #footer="{ close }">
      <PButton variant="ghost" @click="close">{{ t('workspace.sessions.cancel') }}</PButton>
      <PButton variant="ghost" :disabled="busy" @click="save">{{ t('workspace.sessions.save') }}</PButton>
      <PButton variant="primary" :disabled="busy" @click="saveAndRun">{{ t('workspace.sessions.login.saveRun') }}</PButton>
    </template>
  </PComposer>
</template>

<style scoped src="./login-recipe.css"></style>
