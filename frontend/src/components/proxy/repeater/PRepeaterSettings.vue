<script setup lang="ts">
/**
 * Per-tab settings of the Repeater, in a popover: the test account the
 * tab sends as (its headers and matching cookies replace the request's,
 * and its flows carry its role label), follow redirects (each hop
 * scope-checked), timeout, updating Content-Length, and a note on the
 * tab. Switches and the account save at once; the timeout and the note
 * save on blur.
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { sessionProfilesApi } from '@/api/resources'
import type { TabRead, TabSettings } from '@/api/repeaterTypes'
import type { SessionProfile } from '@/api/sessionProfileTypes'
import { useWorkspaceStore } from '@/stores/workspace'

interface Props {
  tab: TabRead
}

const props = defineProps<Props>()

const emit = defineEmits<{
  settings: [value: Partial<TabSettings>]
  note:     [value: string | null]
  profile:  [value: number | null]
}>()

const workspace = useWorkspaceStore()
const profiles = ref<SessionProfile[]>([])

async function loadProfiles(open: boolean): Promise<void> {
  if (open && workspace.ready) {
    profiles.value = await sessionProfilesApi.list().catch(() => [])
  }
}

const timeout = ref<number>(props.tab.settings.timeout)
const note = ref<string>(props.tab.note ?? '')

const timeoutError = computed<string | null>(() =>
  Number.isInteger(timeout.value) && timeout.value >= 1 && timeout.value <= 300 ? null : '1 to 300 seconds',
)

watch(() => props.tab, (tab) => {
  timeout.value = tab.settings.timeout
  note.value = tab.note ?? ''
})

function saveTimeout(): void {
  if (!timeoutError.value && timeout.value !== props.tab.settings.timeout) {
    emit('settings', { timeout: timeout.value })
  }
}

function saveNote(): void {
  const value = note.value.trim() || null

  if (value !== props.tab.note) {
    emit('note', value)
  }
}
</script>

<template>
  <Popover @update:open="loadProfiles">
    <PopoverTrigger as-child>
      <button type="button" class="p-repeater__icon" aria-label="Tab settings and note" title="Tab settings and note">
        <PIcon name="settings" :size="14" />
        <span v-if="tab.note" class="p-tabset__marker" />
      </button>
    </PopoverTrigger>

    <PopoverContent align="end" :side-offset="6" class="w-80 p-0">
      <div class="p-tabset">
        <span class="p-tabset__label">This tab</span>

        <label class="p-tabset__row">
          <span>Send as<small>A test account from Overview</small></span>
          <select
            class="p-tabset__select"
            :value="tab.session_profile_id ?? ''"
            aria-label="Test account this tab sends as"
            @change="emit('profile', ($event.target as HTMLSelectElement).value ? Number(($event.target as HTMLSelectElement).value) : null)"
          >
            <option value="">Nobody (as written)</option>
            <option v-for="profile in profiles" :key="profile.id" :value="profile.id">{{ profile.name }}{{ profile.role ? ` · ${profile.role}` : '' }}{{ profile.health === 'expired' ? ' (expired)' : '' }}</option>
            <option v-if="tab.session_profile_id && !profiles.some((item) => item.id === tab.session_profile_id)" :value="tab.session_profile_id">Account #{{ tab.session_profile_id }}</option>
          </select>
        </label>

        <label class="p-tabset__row">
          <span>Follow redirects<small>Up to 5, each hop checked against scope</small></span>
          <PToggle :model-value="tab.settings.follow_redirects" @update:model-value="emit('settings', { follow_redirects: $event })" />
        </label>

        <label class="p-tabset__row">
          <span>Update Content-Length<small>Replace it with the real body length</small></span>
          <PToggle :model-value="tab.settings.update_content_length" @update:model-value="emit('settings', { update_content_length: $event })" />
        </label>

        <label class="p-tabset__row">
          <span>Timeout<small :class="{ 'is-err': timeoutError }">{{ timeoutError ?? 'Seconds to wait for the response' }}</small></span>
          <input v-model.number="timeout" class="p-tabset__number" type="number" min="1" max="300" @blur="saveTimeout" @keydown.enter="saveTimeout" />
        </label>

        <span class="p-tabset__label">Note</span>
        <textarea v-model="note" class="p-tabset__note" rows="3" maxlength="4000" placeholder="What this request is for" @blur="saveNote" />
      </div>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-tabset {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px;
}

.p-tabset__label {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-tabset__select {
  max-width: 150px;
  height: 28px;
  padding: 0 6px;
  border: 0;
  border-radius: var(--r-1);
  background: var(--bg-sunken);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-tabset__row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-tabset__row span {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-tabset__row small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-tabset__row small.is-err {
  color: var(--err);
}

.p-tabset__number {
  width: 72px;
  height: 30px;
  padding: 0 8px;
  border: 0;
  outline: none;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-tabset__note {
  width: 100%;
  padding: 8px 10px;
  border: 0;
  outline: none;
  resize: vertical;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font: inherit;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-tabset__note:focus,
.p-tabset__number:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-tabset__marker {
  position: absolute;
  top: 6px;
  right: 6px;
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: var(--accent);
}
</style>

<style scoped src="./repeater-icon.css"></style>
