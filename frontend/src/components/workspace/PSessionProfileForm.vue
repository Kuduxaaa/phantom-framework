<script setup lang="ts">
/**
 * Add or edit a test account: name, role label, headers, a cookie jar
 * scoped by domain and path, and the check request that tells whether
 * the session still works. Values are write-only: an existing row shows
 * its name with an empty value, and leaving it empty keeps the stored
 * value.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { SessionProfile, SessionProfileInput } from '@/api/sessionProfileTypes'
import { t } from '@/i18n'
import { draftOf, draftProblem, emptyDraft, inputOf, type ProfileDraft } from '@/utils/sessionProfiles'

interface Props {
  profile?: SessionProfile | null
  saving?:  boolean
}

const props = withDefaults(defineProps<Props>(), { profile: null, saving: false })

const emit = defineEmits<{
  save:   [input: SessionProfileInput]
  cancel: []
}>()

const draft = ref<ProfileDraft>(props.profile ? draftOf(props.profile) : emptyDraft())

const problem = computed<string | null>(() => draftProblem(draft.value))

function submit(): void {
  if (!problem.value) {
    emit('save', inputOf(draft.value))
  }
}
</script>

<template>
  <form class="p-profile-form" @submit.prevent="submit" @keydown.esc.stop="emit('cancel')">
    <div class="p-profile-form__row">
      <label>
        <span>{{ t('workspace.sessions.name') }}</span>
        <input v-model="draft.name" type="text" maxlength="80" spellcheck="false" />
      </label>
      <label>
        <span>{{ t('workspace.sessions.role') }}</span>
        <input v-model="draft.role" type="text" maxlength="64" spellcheck="false" :placeholder="t('workspace.sessions.roleHint')" />
      </label>
    </div>

    <fieldset>
      <legend>{{ t('workspace.sessions.headers') }}</legend>
      <div v-for="(header, index) in draft.headers" :key="`h${index}`" class="p-profile-form__pair">
        <input v-model="header.name" spellcheck="false" :placeholder="t('workspace.sessions.header')" :aria-label="`${t('workspace.sessions.header')} ${index + 1}`" />
        <input v-model="header.value" type="password" autocomplete="off" spellcheck="false" :placeholder="header.kept ? t('workspace.sessions.keep') : t('workspace.sessions.value')" :aria-label="`${t('workspace.sessions.value')} ${index + 1}`" />
        <button type="button" class="p-profile-form__remove" :aria-label="`${t('workspace.sessions.delete')} ${header.name}`" @click="draft.headers.splice(index, 1)"><PIcon name="close" :size="12" /></button>
      </div>
      <button type="button" class="p-profile-form__add" @click="draft.headers.push({ name: '', value: '', kept: false })"><PIcon name="plus" :size="12" /> {{ t('workspace.sessions.addHeader') }}</button>
    </fieldset>

    <fieldset>
      <legend>{{ t('workspace.sessions.cookies') }}</legend>
      <div v-for="(cookie, index) in draft.cookies" :key="`c${index}`" class="p-profile-form__cookie">
        <input v-model="cookie.name" spellcheck="false" :placeholder="t('workspace.sessions.name')" :aria-label="`Cookie ${index + 1} ${t('workspace.sessions.name')}`" />
        <input v-model="cookie.value" type="password" autocomplete="off" spellcheck="false" :placeholder="cookie.kept ? t('workspace.sessions.keep') : t('workspace.sessions.value')" :aria-label="`Cookie ${index + 1} ${t('workspace.sessions.value')}`" />
        <input v-model="cookie.domain" spellcheck="false" :placeholder="t('workspace.sessions.domain')" :aria-label="`Cookie ${index + 1} ${t('workspace.sessions.domain')}`" />
        <input v-model="cookie.path" spellcheck="false" :placeholder="t('workspace.sessions.path')" :aria-label="`Cookie ${index + 1} ${t('workspace.sessions.path')}`" />
        <label class="p-profile-form__check"><input v-model="cookie.host_only" type="checkbox" /> {{ t('workspace.sessions.hostOnly') }}</label>
        <button type="button" class="p-profile-form__remove" :aria-label="`${t('workspace.sessions.delete')} ${cookie.name}`" @click="draft.cookies.splice(index, 1)"><PIcon name="close" :size="12" /></button>
      </div>
      <button type="button" class="p-profile-form__add" @click="draft.cookies.push({ name: '', value: '', domain: '', path: '/', host_only: false, kept: false })"><PIcon name="plus" :size="12" /> {{ t('workspace.sessions.addCookie') }}</button>
    </fieldset>

    <div class="p-profile-form__row is-check">
      <label class="is-wide">
        <span>{{ t('workspace.sessions.checkUrl') }}</span>
        <input v-model="draft.checkUrl" type="url" spellcheck="false" :placeholder="t('workspace.sessions.checkHint')" />
      </label>
      <label>
        <span>{{ t('workspace.sessions.expect') }}</span>
        <input v-model="draft.expect" type="text" inputmode="numeric" maxlength="3" />
      </label>
      <label>
        <span>{{ t('workspace.sessions.expectText') }}</span>
        <input v-model="draft.expectText" type="text" maxlength="200" spellcheck="false" />
      </label>
    </div>

    <footer>
      <span v-if="problem" class="p-profile-form__problem">{{ problem }}</span>
      <PButton variant="ghost" size="sm" type="button" @click="emit('cancel')">{{ t('workspace.sessions.cancel') }}</PButton>
      <PButton variant="accent" size="sm" type="submit" :disabled="Boolean(problem) || saving">{{ t('workspace.sessions.save') }}</PButton>
    </footer>
  </form>
</template>

<style scoped src="./session-profile-form.css"></style>
