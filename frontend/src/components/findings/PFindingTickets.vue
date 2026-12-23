<script setup lang="ts">
/**
 * A finding's tickets on its Fix tab: the issues made from it with their
 * state (Sync reads it again for GitHub and GitLab), and Create ticket:
 * choose a tracker, review the drafted title, body and labels
 * (credentials already masked), edit them, then create. Nothing is sent
 * before Create.
 */

import { onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import { trackersApi } from '@/api/resources'
import type { FindingTicket, TicketDraft, Tracker } from '@/api/trackerTypes'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import type { Finding } from '@/types'
import { syncs, TRACKER_NAMES } from '@/utils/trackers'

interface Props {
  finding: Finding
}

const props = defineProps<Props>()

const ui = useUiStore()
const vaults = useVaultsStore()

const tickets = ref<FindingTicket[]>([])
const trackers = ref<Tracker[]>([])
const chosen = ref<string>('')
const draft = ref<TicketDraft | null>(null)
const labels = ref<string>('')
const busy = ref<boolean>(false)

async function load(): Promise<void> {
  if (vaults.activeId === null) {
    return
  }

  try {
    const [found, configured] = await Promise.all([trackersApi.tickets(vaults.activeId, props.finding.id), trackersApi.list()])

    tickets.value = found
    trackers.value = configured
    chosen.value = chosen.value || (configured[0] ? String(configured[0].id) : '')
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(load)
watch(() => props.finding.id, () => {
  draft.value = null
  void load()
})

async function start(): Promise<void> {
  if (vaults.activeId === null || !chosen.value) {
    return
  }

  try {
    draft.value = await trackersApi.draft(vaults.activeId, props.finding.id, Number(chosen.value))
    labels.value = draft.value.labels.join(', ')
  } catch (error) {
    ui.fail(error)
  }
}

async function create(): Promise<void> {
  if (vaults.activeId === null || !draft.value) {
    return
  }

  busy.value = true

  try {
    const made = await trackersApi.createTicket(vaults.activeId, props.finding.id, { ...draft.value, labels: labels.value.split(',').map((item) => item.trim()).filter(Boolean) })

    ui.notify(`Created ${made.key}`)
    draft.value = null
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function sync(ticket: FindingTicket): Promise<void> {
  if (vaults.activeId === null) {
    return
  }

  try {
    const fresh = await trackersApi.sync(vaults.activeId, props.finding.id, ticket.id)

    tickets.value = tickets.value.map((item) => (item.id === fresh.id ? fresh : item))
    ui.notify(`${fresh.key} is ${fresh.closed ? 'closed' : 'open'}`)
  } catch (error) {
    ui.fail(error)
  }
}

function options(): SelectOption[] {
  return trackers.value.map((item) => ({ value: String(item.id), label: `${item.name} · ${TRACKER_NAMES[item.kind]}` }))
}
</script>

<template>
  <section class="p-tickets">
    <h3>Tickets</h3>

    <ul v-if="tickets.length" class="p-tickets__list">
      <li v-for="ticket in tickets" :key="ticket.id">
        <a :href="ticket.url" target="_blank" rel="noopener noreferrer">{{ TRACKER_NAMES[ticket.tracker_kind] }} {{ ticket.key }}</a>
        <span :data-closed="ticket.closed">{{ ticket.closed ? 'closed' : 'open' }}</span>
        <PButton v-if="syncs(ticket.tracker_kind) && ticket.tracker_id !== null" size="sm" variant="ghost" @click="sync(ticket)">Sync</PButton>
      </li>
    </ul>

    <p v-if="!trackers.length" class="p-tickets__hint">Add an issue tracker in Settings › Integrations to create tickets from findings.</p>

    <form v-else-if="draft" class="p-tickets__draft" @submit.prevent="create">
      <PInput v-model="draft.title" aria-label="Ticket title" />
      <PTextarea v-model="draft.body" :rows="10" />
      <PInput v-model="labels" aria-label="Labels" />
      <p class="p-tickets__hint">Review before creating: credentials are masked, and masked again when it is sent.</p>
      <div class="p-tickets__row">
        <PButton type="button" size="sm" variant="ghost" @click="draft = null">Cancel</PButton>
        <PButton type="submit" size="sm" :disabled="busy || !draft.title.trim()">Create ticket</PButton>
      </div>
    </form>

    <div v-else class="p-tickets__row p-tickets__start">
      <PSelect v-model="chosen" :options="options()" size="sm" label="Tracker" />
      <PButton size="sm" variant="ghost" :disabled="!chosen" @click="start">Create ticket…</PButton>
    </div>
  </section>
</template>

<style scoped>
.p-tickets {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-tickets h3 {
  margin: 0;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-tickets__list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-tickets__list li {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 12.5px;
}

.p-tickets__list a {
  font-family: var(--font-mono);
  color: var(--fg);
}

.p-tickets__list span {
  color: var(--fg-muted);
}

.p-tickets__list span[data-closed='true'] {
  color: var(--success-text, var(--fg-muted));
}

.p-tickets__hint {
  margin: 0;
  font-size: 11.5px;
  color: var(--fg-faint);
}

.p-tickets__draft {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-tickets__row {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

.p-tickets__start {
  justify-content: flex-start;
}
</style>
