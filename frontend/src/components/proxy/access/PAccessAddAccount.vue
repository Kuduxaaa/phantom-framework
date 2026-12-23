<script setup lang="ts">
/**
 * Add the first test account without leaving the check: a name, a role,
 * and one pasted header line — a `Cookie:` or `Authorization:` header
 * taken from a captured request. The line is parsed here into the saved
 * account; its value is sent once and never shown again.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { sessionProfilesApi } from '@/api/resources'
import type { SessionProfileInput } from '@/api/sessionProfileTypes'
import { useAccessStore } from '@/stores/access'
import { useUiStore } from '@/stores/ui'

const props = defineProps<{ host: string }>()
const emit = defineEmits<{ added: [] }>()

const access = useAccessStore()
const ui = useUiStore()

const name = ref<string>('')
const role = ref<string>('')
const header = ref<string>('')
const busy = ref<boolean>(false)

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
  if (!parsed.value) {
    return
  }

  busy.value = true

  try {
    await sessionProfilesApi.create(access.requireVault(), parsed.value)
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
  font-size: 13px;
}

.p-access-add textarea {
  font-family: var(--font-mono);
  font-size: 12px;
  resize: vertical;
}

.p-access-add__foot {
  display: flex;
  justify-content: flex-end;
}
</style>
