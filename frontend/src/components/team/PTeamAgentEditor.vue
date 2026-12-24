<script setup lang="ts">
/**
 * One agent in a dialog: icon and name, its role, how it should work, its
 * skills, what it may do and the model it runs on.
 */

import { computed, ref, watch } from 'vue'
import type { Duty, TeamAgent, TeamAgentInput } from '@/api/teamTypes'
import { skillsApi } from '@/api/resources'
import type { SkillSummary } from '@/api/skillTypes'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PInput from '@/components/atoms/PInput.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useProvidersStore } from '@/stores/providers'
import { useTeamStore } from '@/stores/team'
import { modelName } from '@/utils/agent/models'
import { AGENT_ICONS, DUTIES } from '@/utils/team'
import PTeamFace from './PTeamFace.vue'

interface Props {
  open:  boolean
  agent: TeamAgent | null
}

const props = defineProps<Props>()
const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const team = useTeamStore()
const providers = useProvidersStore()

const EMPTY: TeamAgentInput = { name: '', duty: 'researcher', about: '', prompt: '', icon: 'agent', skills: [], access: 'test', provider_id: null, model: null, enabled: true }

const form = ref<TeamAgentInput>({ ...EMPTY })
const skills = ref<SkillSummary[]>([])
const picking = ref<boolean>(false)
const search = ref<string>('')
const busy = ref<boolean>(false)
const error = ref<string | null>(null)

const duty = computed(() => DUTIES.find((item) => item.value === form.value.duty)!)
const offered = computed(() => {
  const words = search.value.trim().toLowerCase()

  return skills.value.filter((skill) => !form.value.skills.includes(skill.id) && `${skill.name} ${skill.summary}`.toLowerCase().includes(words)).slice(0, 40)
})
const places = computed(() => [{ value: '', label: 'Same as the team' }, ...providers.items.filter((item) => item.enabled).map((item) => ({ value: String(item.id), label: item.display_name }))])
const models = computed(() => {
  const id = form.value.provider_id
  const known = id === null ? [] : providers.models[id] ?? []
  const own = providers.byId(id)?.model
  const ids = [...new Set([...(own ? [own] : []), ...(form.value.model ? [form.value.model] : []), ...known.map((item) => item.id)])]

  return ids.map((value) => ({ value, label: modelName(known.find((item) => item.id === value), value) ?? value }))
})

watch(() => props.open, (open) => {
  if (!open) {
    return
  }

  error.value = null
  search.value = ''

  const { id: _id, key: _key, ...known } = props.agent ?? { id: 0, key: null, ...EMPTY }

  form.value = { ...known, skills: [...known.skills] }
  void providers.load()
  skillsApi.list({}).then((page) => (skills.value = page.items.filter((item) => item.enabled))).catch(() => undefined)
}, { immediate: true })

watch(() => form.value.provider_id, (id) => id !== null && void providers.discover(id).catch(() => undefined))

function nameOf(id: string): string {
  return skills.value.find((skill) => skill.id === id)?.name ?? id
}

function setDuty(value: string): void {
  form.value.duty = value as Duty

  if (!duty.value.access.includes(form.value.access)) {
    form.value.access = 'read'
  }
}

async function save(): Promise<void> {
  busy.value = true
  error.value = null

  try {
    await team.save({ ...form.value, name: form.value.name.trim() }, props.agent?.id ?? null)
    emit('update:open', false)
  } catch (failure) {
    error.value = failure instanceof Error ? failure.message : 'Could not save'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <PComposer :open="open" size="lg" :title="agent ? agent.name : 'New agent'" description="Give it a name, a job and an attitude." @update:open="(value: boolean) => emit('update:open', value)">
    <div class="p-agent-edit__who">
      <Popover v-model:open="picking">
        <PopoverTrigger as-child>
          <button type="button" class="p-agent-edit__icon" aria-label="Change the icon"><PTeamFace :icon="form.icon" :size="58" /></button>
        </PopoverTrigger>
        <PopoverContent align="start" class="p-agent-edit__icons">
          <button v-for="icon in AGENT_ICONS" :key="icon" type="button" :aria-label="icon" :aria-pressed="form.icon === icon" @click="form.icon = icon; picking = false"><PIcon :name="icon" :size="17" /></button>
        </PopoverContent>
      </Popover>
      <PFormField label="Name"><PInput v-model="form.name" placeholder="Mira" autofocus /></PFormField>
      <PFormField label="Good at"><PInput v-model="form.about" placeholder="Sign-in, sessions and tokens" /></PFormField>
    </div>

    <PFormField label="Role">
      <div class="p-agent-edit__duties" role="radiogroup" aria-label="Role">
        <button v-for="item in DUTIES" :key="item.value" type="button" role="radio" :aria-checked="form.duty === item.value" @click="setDuty(item.value)">
          <strong>{{ item.label }}</strong><span>{{ item.text }}</span>
        </button>
      </div>
    </PFormField>

    <PFormField label="System prompt" hint="How it should think and what to care about. Phantom's own rules always stay on top.">
      <PTextarea v-model="form.prompt" :rows="6" placeholder="Follow the money. Ignore cosmetic issues." />
    </PFormField>

    <PFormField label="Skills">
      <div class="p-agent-edit__skills">
        <button v-for="id in form.skills" :key="id" type="button" class="p-agent-edit__skill" :aria-label="`Remove ${nameOf(id)}`" @click="form.skills = form.skills.filter((item) => item !== id)">{{ nameOf(id) }}<PIcon name="close" :size="11" /></button>
        <Popover v-if="form.skills.length < 12">
          <PopoverTrigger as-child><button type="button" class="p-agent-edit__skill is-add"><PIcon name="plus" :size="12" />Add a skill</button></PopoverTrigger>
          <PopoverContent align="start" class="p-agent-edit__pick">
            <input v-model="search" placeholder="Find a skill" aria-label="Find a skill">
            <div>
              <button v-for="skill in offered" :key="skill.id" type="button" @click="form.skills = [...form.skills, skill.id]"><strong>{{ skill.name }}</strong><span>{{ skill.summary }}</span></button>
              <p v-if="!offered.length">Nothing by that name.</p>
            </div>
          </PopoverContent>
        </Popover>
      </div>
    </PFormField>

    <div class="p-composer-row">
      <PFormField label="Access" :hint="form.access === 'test' ? 'Read the workspace and send requests in scope. Still asks you first.' : 'Look, but not touch.'">
        <PSegmented v-if="duty.access.length > 1" v-model="form.access" :options="[{ value: 'read', label: 'Only read' }, { value: 'test', label: 'Read and test' }]" label="Access" />
        <span v-else class="p-agent-edit__fixed">Only read</span>
      </PFormField>
      <PFormField label="Model">
        <div class="p-agent-edit__model">
          <PSelect :model-value="form.provider_id === null ? '' : String(form.provider_id)" :options="places" size="md" label="Connection" @update:model-value="(value) => { form.provider_id = value ? Number(value) : null; form.model = null }" />
          <PSelect v-if="form.provider_id !== null && models.length" :model-value="form.model ?? models[0]!.value" :options="models" size="md" label="Model" @update:model-value="(value) => (form.model = value)" />
        </div>
      </PFormField>
    </div>

    <p v-if="error" class="p-agent-edit__error" role="alert">{{ error }}</p>

    <template #footer>
      <PButton variant="ghost" @click="emit('update:open', false)">Cancel</PButton>
      <PButton variant="accent" :disabled="busy || !form.name.trim()" @click="save">{{ agent ? 'Save' : 'Add to the team' }}</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-agent-edit__who {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) minmax(0, 1.5fr);
  align-items: end;
  gap: 14px;
}

.p-agent-edit__icon {
  border-radius: 18px;
}

.p-agent-edit__icon:hover {
  background: var(--hover);
}

.p-agent-edit__duties {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.p-agent-edit__duties button {
  display: grid;
  align-content: start;
  gap: 3px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  text-align: left;
}

.p-agent-edit__duties button:hover {
  background: var(--hover);
}

.p-agent-edit__duties [aria-checked='true'] {
  background: var(--hover);
  box-shadow: inset 0 0 0 1.5px var(--fg);
}

.p-agent-edit__duties strong {
  font-size: 13.5px;
  font-weight: 500;
}

.p-agent-edit__duties span {
  font-size: 12.5px;
  line-height: 1.45;
  color: var(--fg-subtle);
}

.p-agent-edit__skills {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.p-agent-edit__skill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 12px;
  border-radius: 15px;
  background: var(--hover);
  font-size: 13px;
}

.p-agent-edit__skill:hover {
  background: var(--selected);
}

.p-agent-edit__skill.is-add {
  background: none;
  box-shadow: inset 0 0 0 1px var(--line);
  color: var(--fg-subtle);
}

.p-agent-edit__fixed {
  font-size: 13.5px;
  line-height: 32px;
}

.p-agent-edit__model {
  display: grid;
  gap: 8px;
}

.p-agent-edit__error {
  margin: 0;
  font-size: 13px;
  color: var(--err);
}

@media (max-width: 640px) {
  .p-agent-edit__who {
    grid-template-columns: auto minmax(0, 1fr);
  }

  .p-agent-edit__who > :last-child {
    grid-column: 1 / -1;
  }
}
</style>

<style>
.p-agent-edit__icons {
  display: grid;
  grid-template-columns: repeat(6, 38px);
  gap: 4px;
  width: auto;
  padding: 8px;
}

.p-agent-edit__icons button {
  display: grid;
  place-items: center;
  height: 38px;
  border-radius: var(--r-2);
}

.p-agent-edit__icons button:hover,
.p-agent-edit__icons [aria-pressed='true'] {
  background: var(--selected);
}

.p-agent-edit__pick {
  width: 340px;
  padding: 6px;
}

.p-agent-edit__pick input {
  width: 100%;
  height: 34px;
  padding: 0 10px;
  border: 0;
  background: none;
  font-size: 13.5px;
  color: var(--fg);
  outline: none;
}

.p-agent-edit__pick > div {
  max-height: 260px;
  overflow: auto;
}

.p-agent-edit__pick > div button {
  display: grid;
  gap: 1px;
  width: 100%;
  padding: 7px 10px;
  border-radius: var(--r-2);
  text-align: left;
}

.p-agent-edit__pick > div button:hover {
  background: var(--hover);
}

.p-agent-edit__pick strong {
  font-size: 13px;
  font-weight: 500;
}

.p-agent-edit__pick span,
.p-agent-edit__pick p {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-agent-edit__pick p {
  margin: 8px 10px;
}
</style>
