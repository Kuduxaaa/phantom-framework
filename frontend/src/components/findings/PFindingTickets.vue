<script setup lang="ts">
/**
 * The tickets made from a finding, whatever tracker they are in: each a
 * link to its issue, with whether it is open only where Phantom reads
 * the state back. While Linear is connected, Create Linear issue: pick
 * one of the allowed teams (the default first), review the masked draft
 * (title, description, priority), and only then send it. The created
 * issue joins the list.
 * Nothing shows for a finding without tickets while Linear is not
 * connected.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import { integrationsApi, trackersApi } from '@/api/resources'
import type { LinearIssueDraft } from '@/api/integrationTypes'
import type { FindingTicket } from '@/api/trackerTypes'
import { t } from '@/i18n'
import { useIntegrationsStore } from '@/stores/integrations'
import { useUiStore } from '@/stores/ui'
import { LINEAR_PRIORITIES } from '@/utils/integrations'
import { enumLabel } from '@/utils/menus/finding'
import { TRACKER_NAMES, syncs } from '@/utils/trackers'

interface Props {
  findingId: number
}

const props = defineProps<Props>()

const ui = useUiStore()
const integrations = useIntegrationsStore()

const tickets = ref<FindingTicket[]>([])
const failure = ref<string | null>(null)

const creating = ref<boolean>(false)
const team = ref<string>('')
const draft = ref<LinearIssueDraft | null>(null)
const draftFailure = ref<string | null>(null)
const title = ref<string>('')
const description = ref<string>('')
const priority = ref<string>('0')
const busy = ref<boolean>(false)

const linear = computed<boolean>(() => integrations.linear?.connected === true)
const teams = computed<SelectOption[]>(() => (integrations.linear?.places ?? []).map((place) => ({ value: place.id, label: place.name })))
const priorities = computed<SelectOption[]>(() => LINEAR_PRIORITIES.map((value) => ({ value: String(value), label: t(`integrations.tickets.p${value}`) })))
const priorityHint = computed<string>(() => {
  const map = Object.entries(integrations.setups.linear?.priorities ?? {})

  return map.length ? t('integrations.tickets.priorityHint', { map: map.map(([severity, value]) => `${enumLabel(severity)}: ${t(`integrations.tickets.p${value as 0 | 1 | 2 | 3 | 4}`)}`).join(', ') }) : ''
})

const visible = computed<boolean>(() => tickets.value.length > 0 || linear.value || failure.value !== null)

/**
 * Read the tickets of the finding.
 */
async function load(): Promise<void> {
  const id = props.findingId

  failure.value = null

  try {
    const list = await trackersApi.tickets(id)

    if (id === props.findingId) {
      tickets.value = list
    }
  } catch (error) {
    if (id === props.findingId) {
      failure.value = error instanceof Error ? error.message : String(error)
    }
  }
}

/**
 * Read the draft of the issue for the chosen team. Nothing is sent.
 */
async function prepare(): Promise<void> {
  const id = props.findingId
  const chosen = team.value

  draft.value = null
  draftFailure.value = null

  try {
    const result = await integrationsApi.draftIssue(id, chosen)

    if (id === props.findingId && chosen === team.value && creating.value) {
      draft.value = result
      title.value = result.title
      description.value = result.description
      priority.value = String(result.priority)
    }
  } catch (error) {
    if (id === props.findingId && chosen === team.value) {
      draftFailure.value = error instanceof Error ? error.message : String(error)
    }
  }
}

/**
 * Whether the ticket's state is read back: the trackers that sync, and
 * Linear while it is connected.
 */
function tracked(ticket: FindingTicket): boolean {
  return syncs(ticket.tracker_kind) || (ticket.tracker_kind === 'linear' && linear.value)
}

function start(): void {
  const preferred = integrations.linear?.default_place_id

  creating.value = true
  team.value = teams.value.find((item) => item.value === preferred)?.value ?? teams.value[0]?.value ?? ''
  void integrations.setupOf('linear')

  if (team.value) {
    void prepare()
  }
}

function pickTeam(value: string): void {
  team.value = value
  void prepare()
}

function cancel(): void {
  creating.value = false
  draft.value = null
  draftFailure.value = null
}

async function submit(): Promise<void> {
  if (!draft.value || !title.value.trim() || busy.value) {
    return
  }

  busy.value = true

  try {
    const ticket = await integrationsApi.createIssue({
      finding_id:  props.findingId,
      team_id:     team.value,
      title:       title.value.trim(),
      description: description.value,
      priority:    Number(priority.value),
    })

    tickets.value = [...tickets.value.filter((item) => item.id !== ticket.id), ticket]
    ui.notify(t('integrations.tickets.created', { key: ticket.key }))
    cancel()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

watch(() => props.findingId, () => {
  tickets.value = []
  cancel()
  void load()
  void integrations.ensure()
}, { immediate: true })
</script>

<template>
  <section v-if="visible" class="p-finding-tickets">
    <h3>{{ t('integrations.tickets.title') }}</h3>

    <p v-if="failure" class="p-finding-tickets__note is-err" role="alert">{{ t('integrations.tickets.failed', { error: failure }) }}</p>

    <ul v-if="tickets.length" class="p-finding-tickets__list">
      <li v-for="ticket in tickets" :key="ticket.id">
        <span class="p-finding-tickets__kind">{{ TRACKER_NAMES[ticket.tracker_kind] }}</span>
        <a :href="ticket.url" target="_blank" rel="noopener noreferrer" :title="t('integrations.tickets.openIn', { key: ticket.key, service: TRACKER_NAMES[ticket.tracker_kind] })">{{ ticket.key }} <PIcon name="external" :size="11" /></a>
        <span v-if="tracked(ticket)" class="p-finding-tickets__state" :class="{ 'is-closed': ticket.closed }">{{ ticket.closed ? t('integrations.tickets.closed') : t('integrations.tickets.open') }}</span>
      </li>
    </ul>

    <PButton v-if="linear && !creating" variant="secondary" @click="start"><PIcon name="plus" :size="13" />{{ t('integrations.tickets.create') }}</PButton>

    <form v-if="creating" class="p-finding-tickets__form" :aria-label="t('integrations.tickets.create')" @submit.prevent="submit">
      <p v-if="!teams.length" class="p-finding-tickets__note">
        {{ t('integrations.tickets.noTeams') }}
        <RouterLink :to="{ path: '/settings', query: { section: 'webhooks' } }">{{ t('integrations.tickets.openSettings') }}</RouterLink>
      </p>

      <template v-else>
        <header>
          <strong>{{ t('integrations.tickets.reviewTitle') }}</strong>
          <span>{{ t('integrations.tickets.reviewText') }}</span>
        </header>

        <PFormField :label="t('integrations.tickets.team')">
          <PSelect :model-value="team" :options="teams" size="sm" :disabled="busy" @update:model-value="pickTeam" />
        </PFormField>

        <p v-if="draftFailure" class="p-finding-tickets__note is-err" role="alert">
          {{ t('integrations.tickets.draftFailed', { error: draftFailure }) }}
          <button type="button" @click="prepare">{{ t('integrations.retry') }}</button>
        </p>
        <p v-else-if="!draft" class="p-finding-tickets__note" role="status">{{ t('integrations.tickets.drafting') }}</p>

        <template v-else>
          <p v-if="draft.existing?.length" class="p-finding-tickets__note is-warn" role="note">{{ t('integrations.tickets.existing', { keys: draft.existing.map((item) => item.key).join(', ') }) }}</p>

          <PFormField :label="t('integrations.tickets.issueTitle')">
            <PInput v-model="title" :disabled="busy" />
          </PFormField>
          <PFormField :label="t('integrations.tickets.description')">
            <PTextarea v-model="description" :rows="10" mono :disabled="busy" />
          </PFormField>
          <PFormField :label="t('integrations.tickets.priority')" :hint="priorityHint || undefined">
            <PSelect v-model="priority" :options="priorities" size="sm" :disabled="busy" />
          </PFormField>
        </template>
      </template>

      <div class="p-finding-tickets__actions">
        <PButton type="button" variant="ghost" :disabled="busy" @click="cancel">{{ t('integrations.cancel') }}</PButton>
        <PButton v-if="teams.length" type="submit" variant="primary" :disabled="!draft || !title.trim() || busy">{{ t('integrations.tickets.submit') }}</PButton>
      </div>
    </form>
  </section>
</template>

<style scoped>
.p-finding-tickets {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 10px;
}

.p-finding-tickets h3 {
  margin-bottom: 0;
}

.p-finding-tickets__list {
  display: grid;
  gap: 6px;
  width: 100%;
  margin: 0;
  padding: 0;
  list-style: none;
  font-size: 13px;
}

.p-finding-tickets__list li {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 10px;
}

.p-finding-tickets__kind {
  color: var(--fg-subtle);
}

.p-finding-tickets__list a {
  color: var(--fg);
  overflow-wrap: anywhere;
}

.p-finding-tickets__list a:hover {
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-finding-tickets__state {
  font-size: 12px;
  color: var(--ok);
}

.p-finding-tickets__state.is-closed {
  color: var(--fg-faint);
}

.p-finding-tickets__form {
  display: flex;
  flex-direction: column;
  gap: 12px;
  width: 100%;
  padding: 14px;
  border-radius: var(--r-3);
  background: var(--fill-1);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-finding-tickets__form header {
  display: flex;
  flex-direction: column;
  gap: 2px;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-finding-tickets__form header strong {
  font-size: 13px;
  font-weight: 500;
  color: var(--fg);
}

.p-finding-tickets__note {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-finding-tickets__note.is-err {
  color: var(--err);
}

.p-finding-tickets__note.is-warn {
  color: var(--warn);
}

.p-finding-tickets__note :is(a, button) {
  margin-left: 4px;
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-finding-tickets__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
