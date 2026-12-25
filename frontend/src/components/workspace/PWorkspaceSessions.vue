<script setup lang="ts">
/**
 * The workspace's test accounts (session profiles): name, role label, what
 * they carry (header names and cookie scopes, never values), and whether
 * the session still works, from its check request or a Repeater send
 * that met 401 or 403. Each row has a right-click menu (also the menu
 * key) to check, edit, open its login recipe (`PLoginRecipe`), sign in
 * with it, or delete it, the last confirmed in the row.
 */

import { onBeforeUnmount, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { realtime } from '@/api/realtime'
import { sessionProfilesApi } from '@/api/resources'
import type { SessionProfile, SessionProfileInput } from '@/api/sessionProfileTypes'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { useUiStore } from '@/stores/ui'
import { onMenuKey } from '@/utils/menuKey'
import { sessionProfileMenu, type SessionProfileAction } from '@/utils/menus/sessionProfile'
import PLoginRecipe from './PLoginRecipe.vue'
import PSessionProfileForm from './PSessionProfileForm.vue'

interface Props {
}

const props = defineProps<Props>()

const ui = useUiStore()

const profiles = ref<SessionProfile[]>([])
const editing = ref<number | 'new' | null>(null)
const confirming = ref<number | null>(null)
const busy = ref<boolean>(false)
const recipeOf = ref<SessionProfile | null>(null)

async function load(): Promise<void> {
  try {
    profiles.value = await sessionProfilesApi.list()
  } catch (error) {
    ui.fail(error)
  }
}

async function save(input: SessionProfileInput): Promise<void> {
  busy.value = true

  try {
    if (editing.value === 'new') {
      await sessionProfilesApi.create(input)
    } else if (editing.value !== null) {
      await sessionProfilesApi.update(editing.value, input)
    }

    editing.value = null
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function check(profile: SessionProfile): Promise<void> {
  try {
    await sessionProfilesApi.check(profile.id)
    await load()
  } catch (error) {
    ui.fail(error)
  }
}

async function signIn(profile: SessionProfile): Promise<void> {
  try {
    const result = await sessionProfilesApi.runLogin(profile.id)

    if (result.ok) {
      ui.notify(t('workspace.sessions.login.signedIn', { name: profile.name }))
    } else {
      ui.fail(new Error(result.steps.find((step) => step.error)?.error ?? t('workspace.sessions.login.stopped')))
    }

    await load()
  } catch (error) {
    ui.fail(error)
  }
}

async function remove(profile: SessionProfile): Promise<void> {
  confirming.value = null

  try {
    await sessionProfilesApi.remove(profile.id)
    await load()
  } catch (error) {
    ui.fail(error)
  }
}

function run(profile: SessionProfile, action: SessionProfileAction): void {
  switch (action) {
    case 'check':  void check(profile); break
    case 'edit':   editing.value = profile.id; break
    case 'login':  recipeOf.value = profile; break
    case 'signin': void signIn(profile); break
    case 'delete': confirming.value = profile.id; break
  }
}

function carries(profile: SessionProfile): string {
  const headers = profile.headers.map((item) => item.name)
  const cookies = profile.cookies.map((item) => `${item.name} (${item.domain}${item.path === '/' ? '' : item.path})`)

  return [...headers, ...cookies].join(', ') || '—'
}

void load()

const stop = realtime.on('session_profile.updated', () => void load())

onBeforeUnmount(stop)
</script>

<template>
  <section class="p-sessions" :aria-label="t('workspace.sessions.title')">
    <header class="p-block__head">
      <h2>{{ t('workspace.sessions.title') }}</h2>
      <PButton v-if="editing === null" variant="secondary" size="sm" @click="editing = 'new'">{{ t('workspace.sessions.add') }}</PButton>
    </header>

    <PSessionProfileForm v-if="editing === 'new'" :saving="busy" @save="save" @cancel="editing = null" />

    <ul v-if="profiles.length" class="p-sessions__list p-group">
      <li v-for="profile in profiles" :key="profile.id">
        <PSessionProfileForm v-if="editing === profile.id" :profile="profile" :saving="busy" @save="save" @cancel="editing = null" />
        <PRowConfirm v-else-if="confirming === profile.id" :message="t('workspace.sessions.deleteAsk', { name: profile.name })" @keep="confirming = null" @confirm="remove(profile)" />
        <ContextMenu v-else :modal="false">
          <ContextMenuTrigger as-child>
            <div class="p-sessions__row" tabindex="0" role="group" :aria-label="profile.name" @keydown="onMenuKey" @keydown.delete.prevent="confirming = profile.id">
              <span class="p-sessions__dot" :class="`is-${profile.health}`" aria-hidden="true" />
              <span class="p-sessions__text">
                <strong>{{ profile.name }} <em v-if="profile.role">{{ profile.role }}</em></strong>
                <small>{{ carries(profile) }}</small>
              </span>
              <span class="p-sessions__health" :title="profile.health_note ?? undefined">
                {{ t(`workspace.sessions.health.${profile.health}`) }}
                <small>{{ profile.health_checked_at ? formatDateTime(new Date(profile.health_checked_at)) : t('workspace.sessions.never') }}</small>
              </span>
            </div>
          </ContextMenuTrigger>
          <PObjectMenu :items="sessionProfileMenu(profile)" :label="profile.name" @pick="(action) => run(profile, action)" />
        </ContextMenu>
      </li>
    </ul>

    <p v-else-if="editing === null" class="p-group p-sessions__empty">
      <strong>{{ t('workspace.sessions.empty') }}</strong>
      {{ t('workspace.sessions.lead') }}
    </p>

    <PLoginRecipe
      v-if="recipeOf"
      :open="true"
     
      :profile="recipeOf"
      @update:open="(value: boolean) => { if (!value) recipeOf = null }"
      @changed="load"
    />
  </section>
</template>

<style scoped src="./workspace-sessions.css"></style>
