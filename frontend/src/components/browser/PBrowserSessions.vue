<script setup lang="ts">
/**
 * The browser's sessions side by side: the user's own profile, then one
 * per account, each with cookies of its own. Adding one offers the
 * workspace's session accounts and a clean session. With `onlyAdd` just that
 * button is shown, for a page that lists the sessions itself.
 */

import { computed, ref } from 'vue'
import { sessionProfilesApi } from '@/api/resources'
import type { SessionProfile } from '@/api/sessionProfileTypes'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useBrowserDriveStore } from '@/stores/browserDrive'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

defineProps<{ onlyAdd?: boolean }>()

const drive = useBrowserDriveStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()

const accounts = ref<SessionProfile[]>([])
const busy = ref<boolean>(false)

const free = computed(() => accounts.value.filter((item) => !drive.drive.sessions.some((seat) => seat.name === item.name)))

async function load(open: boolean): Promise<void> {
  if (open && workspace.ready) {
    accounts.value = await sessionProfilesApi.list().catch(() => [])
  }
}

async function add(input: { name?: string; profile_id?: number }): Promise<void> {
  busy.value = true

  try {
    await drive.openSession(input)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

function clean(): void {
  const names = drive.drive.sessions.map((seat) => seat.name)
  let number = 1

  while (names.includes(`Guest ${number}`)) {
    number += 1
  }

  void add({ name: `Guest ${number}` })
}
</script>

<template>
  <div class="p-seats">
    <span v-for="seat in onlyAdd ? [] : drive.drive.sessions" :key="seat.name" class="p-seats__item" :class="{ 'is-on': seat.name === drive.seat?.name }">
      <button type="button" :aria-pressed="seat.name === drive.seat?.name" @click="drive.chosen = seat.name">
        <span v-if="seat.holder === 'agent'" class="p-seats__dot" title="An agent is driving" />
        {{ seat.name === 'main' ? 'You' : seat.name }}
      </button>
      <button v-if="seat.isolated" type="button" class="p-seats__close" :aria-label="`Close ${seat.name}`" @click="drive.closeSession(seat.name).catch(ui.fail)"><PIcon name="close" :size="11" /></button>
    </span>

    <DropdownMenu @update:open="load">
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-seats__add" :disabled="busy" aria-label="Add a session" title="Add a session"><PIcon name="plus" :size="14" /></button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" class="w-60">
        <template v-if="free.length">
          <DropdownMenuLabel>Sign in as</DropdownMenuLabel>
          <DropdownMenuItem v-for="item in free" :key="item.id" @select="add({ profile_id: item.id })">{{ item.name }}</DropdownMenuItem>
          <DropdownMenuSeparator />
        </template>
        <DropdownMenuItem @select="clean">A clean session</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  </div>
</template>

<style scoped>
.p-seats {
  display: flex;
  align-items: center;
  gap: 2px;
  min-width: 0;
  overflow-x: auto;
  scrollbar-width: none;
}

.p-seats__item {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  height: 32px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-seats__item:hover {
  color: var(--fg);
}

.p-seats__item.is-on {
  background: var(--selected);
  color: var(--fg);
}

.p-seats__item > button:first-child {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 100%;
  padding: 0 12px;
}

.p-seats__dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ok);
}

.p-seats__close {
  width: 22px;
  height: 22px;
  margin: 0 5px 0 -6px;
  display: grid;
  place-items: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
}

.p-seats__close:hover,
.p-seats__add:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-seats__add {
  flex-shrink: 0;
  width: 32px;
  height: 32px;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}
</style>
