<script setup lang="ts">
/**
 * The browser's sessions as rows: whose it is, where it stands and who
 * drives it. The chosen one is what the address field and the live view
 * use.
 */

import { ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import type { BrowserSeat } from '@/api/driveTypes'
import { useBrowserDriveStore } from '@/stores/browserDrive'
import { useUiStore } from '@/stores/ui'
import { shortUrl } from '@/utils/browserSteps'

const emit = defineEmits<{ watch: [name: string] }>()

const drive = useBrowserDriveStore()
const ui = useUiStore()

const saving = ref<boolean>(false)

function where(seat: BrowserSeat): string {
  return seat.url && seat.url !== 'about:blank' ? shortUrl(seat.url) : seat.profile_id !== null ? 'Signed in and waiting' : seat.isolated ? 'A clean session' : 'Your own profile'
}

async function save(seat: BrowserSeat): Promise<void> {
  saving.value = true

  try {
    const { name } = await drive.saveAccount(seat)

    ui.notify(`Saved as ${name}. Scans, Repeater and access checks can use it now.`)
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <ul class="p-bseats">
    <li v-for="seat in drive.drive.sessions" :key="seat.name">
      <span class="p-bseats__face" aria-hidden="true">{{ (seat.name === 'main' ? 'You' : seat.name).charAt(0) }}<i v-if="seat.holder === 'agent'" /></span>
      <span class="p-bseats__text">
        <strong>{{ seat.name === 'main' ? 'You' : seat.name }}</strong>
        <small>{{ seat.holder === 'agent' ? `${seat.by ?? 'An agent'} is driving · ` : '' }}{{ where(seat) }}</small>
      </span>
      <PButton v-if="seat.live" :disabled="saving" title="Keep this sign-in as a test account" @click="save(seat)">Save sign-in</PButton>
      <PButton v-if="seat.live" @click="emit('watch', seat.name)">Watch</PButton>
      <PButton v-if="seat.isolated" @click="drive.closeSession(seat.name).catch(ui.fail)">Close</PButton>
    </li>
  </ul>
</template>

<style scoped>
.p-bseats {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-bseats li {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: 56px;
  box-shadow: inset 0 -1px 0 var(--line);
}

.p-bseats__face {
  position: relative;
  flex-shrink: 0;
  width: 32px;
  height: 32px;
  display: grid;
  place-items: center;
  border-radius: 50%;
  background: var(--hover);
  font-size: var(--t-base);
  font-weight: 500;
}

.p-bseats__face i {
  position: absolute;
  right: 0;
  bottom: 0;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--ok);
  box-shadow: 0 0 0 2px var(--surface);
}

.p-bseats__text {
  flex: 1;
  min-width: 0;
  display: grid;
}

.p-bseats__text strong {
  font-size: var(--t-md);
  font-weight: 500;
}

.p-bseats__text small {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}
</style>
