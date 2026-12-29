<script setup lang="ts">
/**
 * Setting up a check from a selection of history requests: what will be
 * sent (and what was left out and why), the accounts to send as, who is
 * allowed to see everything, and — folded away — whether to include the
 * requests that change data. With no account saved yet, the first one is
 * added right here instead of in Settings.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PAccessAddAccount from './PAccessAddAccount.vue'
import { accessApi, sessionProfilesApi } from '@/api/resources'
import type { AccessPreview } from '@/api/accessTypes'
import type { SessionProfile } from '@/api/sessionProfileTypes'
import { useAccessStore } from '@/stores/access'
import { useUiStore } from '@/stores/ui'

const access = useAccessStore()
const ui = useUiStore()

const flowIds = computed<number[]>(() => access.pending?.flowIds ?? [])

const preview = ref<AccessPreview | null>(null)
const profiles = ref<SessionProfile[]>([])
const include = ref<Set<number>>(new Set())
const trusted = ref<Set<number>>(new Set())
const owner = ref<string>('')
const unsafe = ref<boolean>(false)
const showUnsafe = ref<boolean>(false)
const busy = ref<boolean>(false)
const adding = ref<boolean>(false)

const SKIP_LABEL: Record<string, string> = {
  duplicate:    'the same request more than once',
  sign_out:     'sign-out requests',
  asset:        'images, scripts and styles',
  changes_data: 'requests that change data',
  websocket:    'WebSocket sessions',
  incomplete:   'requests whose body was only partly captured',
  no_answer:    'requests with no captured answer',
  error_answer: 'requests answered with an error',
  out_of_scope: 'requests outside your scope',
  method:       'requests with an unusual method',
}

const firstHost = computed<string>(() => preview.value?.hosts[0] ?? '')

const ownerOptions = computed(() => [
  { value: '', label: 'Detected from each request' },
  { value: 'signed_out', label: 'Signed out' },
  ...profiles.value.filter((profile) => include.value.has(profile.id)).map((profile) => ({ value: `p${profile.id}`, label: profile.name })),
])

async function reload(): Promise<void> {[profiles.value] = await Promise.all([sessionProfilesApi.list()])
  include.value = new Set(profiles.value.map((profile) => profile.id))

  for (const profile of profiles.value) {
    if ((profile.role ?? '').toLowerCase().includes('admin')) {
      trusted.value.add(profile.id)
    }
  }

  await loadPreview()
}

async function loadPreview(): Promise<void> {
  try {
    preview.value = await accessApi.preview({ flow_ids: flowIds.value, unsafe: unsafe.value })
  } catch (error) {
    ui.fail(error)
  }
}

function toggleInclude(id: number): void {
  const next = new Set(include.value)

  next.has(id) ? next.delete(id) : next.add(id)
  include.value = next
}

function toggleTrusted(id: number): void {
  const next = new Set(trusted.value)

  next.has(id) ? next.delete(id) : next.add(id)
  trusted.value = next
}

async function onAdded(): Promise<void> {
  adding.value = false
  await reload()
}

async function start(): Promise<void> {
  busy.value = true

  try {
    await access.start({
      flow_ids:    flowIds.value,
      unsafe:      unsafe.value,
      profile_ids: [...include.value],
      owner:       owner.value || null,
      trusted:     [...trusted.value].map((id) => `p${id}`),
    })
  } finally {
    busy.value = false
  }
}

onMounted(reload)
</script>

<template>
  <div class="p-access-setup">
    <header>
      <h2>Access check</h2>
      <p>{{ preview?.label ?? 'Working out what to send…' }}</p>
    </header>

    <section v-if="preview">
      <h3>Accounts</h3>
      <p class="p-access-setup__hint">Each request is sent as every account you keep, and once signed out. Mark an account that is allowed to see everything, such as an administrator, so what it gets never raises an alarm.</p>

      <div v-if="profiles.length" class="p-access-setup__accounts">
        <div v-for="profile in profiles" :key="profile.id" class="p-access-setup__account">
          <label>
            <input type="checkbox" :checked="include.has(profile.id)" @change="toggleInclude(profile.id)" />
            <span>{{ profile.name }}</span>
            <small v-if="profile.role">{{ profile.role }}</small>
          </label>

          <label class="p-access-setup__trusted">
            <input type="checkbox" :checked="trusted.has(profile.id)" :disabled="!include.has(profile.id)" @change="toggleTrusted(profile.id)" />
            <small>may see everything</small>
          </label>
        </div>
      </div>

      <p v-else class="p-access-setup__none">No accounts yet. Add one to send requests as somebody else.</p>

      <div class="p-access-setup__add">
        <button v-if="profiles.length && !adding" type="button" class="p-access-setup__more" @click="adding = true">
          <PIcon name="plus" :size="12" />
          Add account
        </button>

        <PAccessAddAccount v-if="!profiles.length || adding" :host="firstHost" @added="onAdded" />
      </div>
    </section>

    <section v-if="preview && profiles.length">
      <h3>Captured as</h3>
      <p class="p-access-setup__hint">When a request does not show which account captured it, treat it as this one. The owner's own answer is the baseline every other account is compared with.</p>
      <PSelect v-model="owner" :options="ownerOptions" label="Captured as" size="sm" />
    </section>

    <section v-if="preview && (preview.skipped && Object.keys(preview.skipped).length)">
      <h3>Left out</h3>
      <ul class="p-access-setup__skipped">
        <li v-for="(count, reason) in preview.skipped" :key="reason">{{ count }} × {{ SKIP_LABEL[reason] ?? reason }}</li>
      </ul>
    </section>

    <section v-if="preview">
      <button type="button" class="p-access-setup__fold" @click="showUnsafe = !showUnsafe">
        <PIcon :name="showUnsafe ? 'chevron-down' : 'chevron-right'" :size="12" />
        Requests that change data
      </button>

      <div v-if="showUnsafe" class="p-access-setup__unsafe">
        <p>Off by default. Turned on, the check also sends POST, PUT, PATCH and DELETE requests again as each account — these can create, change or delete data on the target. Only do this within your engagement.</p>
        <label>
          <PToggle :model-value="unsafe" @update:model-value="(value: boolean) => { unsafe = value; void loadPreview() }" />
          <span>Include requests that change data</span>
        </label>
      </div>
    </section>

    <footer>
      <PButton variant="accent" :disabled="!preview || preview.requests === 0 || busy || !include.size" @click="start">
        <template #icon><PIcon name="shield" :size="12" /></template>
        Check {{ preview?.requests ?? 0 }} request{{ (preview?.requests ?? 0) === 1 ? '' : 's' }}
      </PButton>
    </footer>
  </div>
</template>

<style scoped>
.p-access-setup {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 20px 24px 32px;
  display: grid;
  gap: 24px;
  align-content: start;
  max-width: 760px;
}

.p-access-setup header h2 {
  font-size: var(--t-lg);
  font-weight: 600;
  color: var(--fg);
}

.p-access-setup header p {
  margin-top: 2px;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-access-setup h3 {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  margin-bottom: 6px;
}

.p-access-setup__hint {
  font-size: var(--t-base);
  color: var(--fg-faint);
  margin-bottom: 10px;
  max-width: 60ch;
}

.p-access-setup__accounts {
  display: grid;
  gap: 2px;
}

.p-access-setup__account {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 8px;
  border-radius: var(--r-2);
}

.p-access-setup__account:hover {
  background: var(--hover);
}

.p-access-setup__account label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-access-setup__account small {
  color: var(--fg-faint);
}

.p-access-setup__trusted {
  color: var(--fg-subtle);
}

.p-access-setup__none {
  font-size: var(--t-base);
  color: var(--fg-muted);
  margin-bottom: 12px;
}

.p-access-setup__add {
  display: grid;
  gap: 12px;
  margin-top: 10px;
}

.p-access-setup__more {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  justify-self: start;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-access-setup__more:hover {
  color: var(--fg);
}

.p-access-setup__skipped {
  display: grid;
  gap: 2px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-access-setup__fold {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-access-setup__unsafe {
  margin-top: 8px;
  padding: 12px;
  border-radius: var(--r-2);
  background: var(--surface-2);
  display: grid;
  gap: 10px;
}

.p-access-setup__unsafe p {
  font-size: var(--t-base);
  color: var(--warn);
  max-width: 60ch;
}

.p-access-setup__unsafe label {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-access-setup footer {
  display: flex;
}
</style>
