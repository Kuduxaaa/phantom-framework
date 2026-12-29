<script setup lang="ts">
/**
 * Add a test account without leaving the check: a name, a role,
 * and one pasted header line — a `Cookie:` or `Authorization:` header
 * taken from a captured request. The line is parsed here into the saved
 * account; its value is sent once and never shown again. A session open in
 * the research browser is saved with one click instead.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { sessionProfilesApi } from '@/api/resources'
import type { BrowserSeat } from '@/api/driveTypes'
import type { SessionProfileInput } from '@/api/sessionProfileTypes'
import { useBrowserDriveStore } from '@/stores/browserDrive'
import { useUiStore } from '@/stores/ui'

const props = defineProps<{ host: string }>()
const emit = defineEmits<{ added: [] }>()

const drive = useBrowserDriveStore()
const ui = useUiStore()

const name = ref<string>('')
const role = ref<string>('')
const header = ref<string>('')
const busy = ref<boolean>(false)

const seats = computed<BrowserSeat[]>(() => drive.drive.sessions.filter((seat) => seat.live && seat.profile_id === null))

const parsed = computed<SessionProfileInput | null>(() => {
  const line = header.value.trim()
  const split = line.indexOf(':')

  if (!name.value.trim() || split < 0) {
    return null
  }

  const key = line.slice(0, split).trim().toLowerCase()
  const value = line.slice(split + 1).trim()

  if (!value) {
    return null
  }

  const input: SessionProfileInput = { name: name.value.trim(), role: role.value.trim() || null, headers: [], cookies: [] }

  if (key === 'cookie') {
    input.cookies = value.split(';').map((pair) => pair.trim()).filter(Boolean).map((pair) => {
      const eq = pair.indexOf('=')

      return { name: pair.slice(0, eq), value: pair.slice(eq + 1), domain: props.host || '', path: '/', host_only: true }
    })
  } else {
    input.headers = [{ name: line.slice(0, split).trim(), value }]
  }

  return input
})

async function save(): Promise<void> {
  const input = parsed.value

  if (input) {
    await keep(() => sessionProfilesApi.create(input))
  }
}

/**
 * Save the sign-in of a browser session, under the typed name if any.
 */
async function take(seat: BrowserSeat): Promise<void> {
  await keep(async () => {
    const saved = await drive.saveAccount(seat, name.value.trim())

    if (role.value.trim()) {
      await sessionProfilesApi.update(saved.id, { role: role.value.trim() })
    }
  })
}

async function keep(create: () => Promise<unknown>): Promise<void> {
  busy.value = true

  try {
    await create()
    name.value = ''
    role.value = ''
    header.value = ''
    emit('added')
    ui.notify('Account saved')
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="p-access-add" @submit.prevent="save">
    <div class="p-access-add__row">
      <input v-model="name" type="text" placeholder="Account name, e.g. Alice" aria-label="Account name" />
      <input v-model="role" type="text" placeholder="Role (optional)" aria-label="Role" />
    </div>

    <textarea
      v-model="header"
      rows="2"
      placeholder="Paste a Cookie or Authorization header from a captured request, e.g. Authorization: Bearer …"
      aria-label="Header"
    />

    <div class="p-access-add__foot">
      <div v-if="seats.length" class="p-access-add__seats">
        <span>Or signed in in the browser:</span>
        <PButton v-for="seat in seats" :key="seat.name" :disabled="busy" @click="take(seat)">{{ seat.name === 'main' ? 'You' : seat.name }}</PButton>
      </div>
      <PButton type="submit" variant="accent" :disabled="!parsed || busy">Save account</PButton>
    </div>
  </form>
</template>

<style scoped>
.p-access-add {
  display: grid;
  gap: 8px;
  max-width: 540px;
}

.p-access-add__row {
  display: flex;
  gap: 8px;
}

.p-access-add input,
.p-access-add textarea {
  width: 100%;
  padding: 7px 10px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--surface);
  color: var(--fg);
  font-size: var(--t-base);
}

.p-access-add textarea {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  resize: vertical;
}

.p-access-add__foot {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.p-access-add__seats {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
