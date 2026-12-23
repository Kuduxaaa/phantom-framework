<script setup lang="ts">
/**
 * Workflows: small jobs that run by themselves
 * (`docs/guides/workflows.md`). The page lists yours and the ready-made
 * ones; an open one reads top to bottom: its name, when it starts, what
 * it does step by step with the settings in place, then what it did.
 * Changes stay a draft until saved; saving makes a new version. One with
 * problems cannot run, and each problem shows on the step it concerns.
 */

import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import PWorkflowRuns from '@/components/workflows/PWorkflowRuns.vue'
import PWorkflowSteps from '@/components/workflows/PWorkflowSteps.vue'
import PWorkflowsHome from '@/components/workflows/PWorkflowsHome.vue'
import PWorkflowTriggers from '@/components/workflows/PWorkflowTriggers.vue'
import PWorkflowVersions from '@/components/workflows/PWorkflowVersions.vue'
import { workflowsApi } from '@/api/resources'
import type { Workflow, WorkflowRun } from '@/api/workflowTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { useWorkflowsStore } from '@/stores/workflows'
import type { WorkflowAction } from '@/utils/menus/workflow'
import { problemsOf } from '@/utils/workflowGraph'

const store = useWorkflowsStore()
const vaults = useVaultsStore()
const ui = useUiStore()
const route = useRoute()
const router = useRouter()

const selected = ref<string | null>(null)
const tab = ref<'runs' | 'versions'>('runs')
const confirming = ref<number | null>(null)
const focused = ref<WorkflowRun | null>(null)
const busy = ref<boolean>(false)
const expecting = ref<boolean>(false)

const wide = computed(() => problemsOf(store.problems, null))
const events = computed<string[]>(() => store.events.filter((event) => !event.startsWith('program')))
const runnable = computed<boolean>(() => Boolean(store.active) && !store.problems.length && !store.dirty)

/**
 * Go to a workflow, or to the list, unless changes are waiting.
 */
function show(id: number | null): void {
  if (store.dirty && id !== store.activeId) {
    ui.notify('Save or discard the changes to this workflow first')

    return
  }

  void router.push({ query: id === null ? {} : { workflow: String(id) } })
}

/**
 * The address names the open workflow, so Back returns to the list.
 */
async function openFromRoute(): Promise<void> {
  const id = Number(route.query.workflow)
  const next = store.items.some((item) => item.id === id) ? id : null

  if (route.name === 'workflows' && next !== store.activeId) {
    selected.value = null
    tab.value = 'runs'
    confirming.value = null
    await store.open(next)
  }
}

watch([() => route.query.workflow, () => store.items.length], () => void openFromRoute())

onMounted(async () => {
  await store.load().catch((error: unknown) => ui.fail(error))
  await openFromRoute()
})

/**
 * Open the draft the agent made from a description, once, when the list
 * is still what is on screen.
 */
watch(() => store.items, (now, before) => {
  const made = expecting.value ? now.find((item) => item.template === 'agent' && !before.some((old) => old.id === item.id)) : undefined

  if (!made) {
    return
  }

  expecting.value = false

  if (!store.active) {
    show(made.id)
    ui.notify(t('workflows.describe.made'))
  }
})

async function create(): Promise<void> {
  if (vaults.activeId === null) {
    return
  }

  try {
    const made = await workflowsApi.create(vaults.activeId, { name: 'New workflow', steps: [{ id: 'select', kind: 'findings.select' }], enabled: false })

    store.upsert(made)
    show(made.id)
  } catch (error) {
    ui.fail(error)
  }
}

async function useTemplate(key: string): Promise<void> {
  if (vaults.activeId === null) {
    return
  }

  try {
    const made = await workflowsApi.fromTemplate(vaults.activeId, key)

    store.upsert(made)
    show(made.id)
    ui.notify('Added. Look it over, then turn it on')
  } catch (error) {
    ui.fail(error)
  }
}

function setSteps(steps: typeof store.draft): void {
  store.draft = steps
  void store.check().catch(() => undefined)
}

function setTriggers(triggers: typeof store.draftTriggers): void {
  store.draftTriggers = triggers
  void store.check().catch(() => undefined)
}

async function save(): Promise<void> {
  busy.value = true

  try {
    const saved = await store.save()

    ui.notify(saved?.problems.length ? `Saved as version ${saved.version}; fix the problems before it can run` : `Saved as version ${saved?.version}`)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function run(workflow: Workflow, dry: boolean): Promise<void> {
  try {
    store.upsertRun(await workflowsApi.start(workflow.vault_id, workflow.id, dry))
    tab.value = 'runs'
  } catch (error) {
    ui.fail(error)
  }
}

async function act(action: WorkflowAction, workflow: Workflow): Promise<void> {
  try {
    if (action === 'open') {
      show(workflow.id)
    } else if (action === 'run' || action === 'dry') {
      if (workflow.id !== store.activeId) {
        show(workflow.id)
      }

      await run(workflow, action === 'dry')
    } else if (action === 'toggle') {
      store.upsert(await workflowsApi.update(workflow.vault_id, workflow.id, { enabled: !workflow.enabled }))
    } else {
      confirming.value = workflow.id
    }
  } catch (error) {
    ui.fail(error)
  }
}

async function remove(workflow: Workflow): Promise<void> {
  try {
    await workflowsApi.remove(workflow.vault_id, workflow.id)
    confirming.value = null
    store.items = store.items.filter((item) => item.id !== workflow.id)

    if (store.activeId === workflow.id) {
      store.reset(undefined)
      show(null)
    }
  } catch (error) {
    ui.fail(error)
  }
}

async function rename(name: string): Promise<void> {
  const workflow = store.active

  if (!workflow || !name.trim() || name.trim() === workflow.name) {
    return
  }

  try {
    store.upsert(await workflowsApi.update(workflow.vault_id, workflow.id, { name: name.trim() }))
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <PMainPanel>
    <PWorkflowsHome
      v-if="!store.active"
      v-model:confirming="confirming"
      :aria-busy="store.loading"
      @blank="create"
      @described="expecting = true"
      @use="useTemplate"
      @act="act"
      @remove="remove"
    />

    <template v-else>
      <div class="p-wf__bar">
        <button type="button" class="p-wf__back" @click="show(null)"><PIcon name="chevron-left" :size="15" />Workflows</button>
        <span />

        <template v-if="store.dirty">
          <PButton variant="ghost" size="md" @click="store.reset(store.active)">Discard</PButton>
          <PButton variant="primary" size="md" :disabled="busy" @click="save">Save</PButton>
        </template>

        <template v-else>
          <label class="p-wf__on">
            {{ store.active.enabled ? 'On' : 'Off' }}
            <PToggle :model-value="store.active.enabled" aria-label="Turned on" :disabled="!runnable && !store.active.enabled" @update:model-value="act('toggle', store.active)" />
          </label>

          <PMoreMenu label="Workflow actions">
            <DropdownMenuItem v-if="store.active.enabled" :disabled="!runnable" @select="run(store.active, true)"><PIcon name="eye" :size="14" />Try it, change nothing</DropdownMenuItem>
            <DropdownMenuItem @select="tab = tab === 'versions' ? 'runs' : 'versions'"><PIcon name="clock" :size="14" />{{ tab === 'versions' ? 'Show runs' : 'Earlier versions' }}</DropdownMenuItem>
            <DropdownMenuSeparator class="bg-hair" />
            <DropdownMenuItem variant="destructive" @select="confirming = store.active.id"><PIcon name="trash" :size="14" />Delete…</DropdownMenuItem>
          </PMoreMenu>

          <PButton v-if="store.active.enabled" variant="primary" size="md" :disabled="!runnable" @click="run(store.active, false)">Run now</PButton>
          <PButton v-else variant="secondary" size="md" :disabled="!runnable" title="Goes through every step and changes nothing" @click="run(store.active, true)">Try it</PButton>
        </template>
      </div>

      <div class="p-wf">
        <PRowConfirm v-if="confirming === store.active.id" :message="`Delete ${store.active.name} and its runs?`" @keep="confirming = null" @confirm="remove(store.active)" />

        <input class="p-wf__name" :value="store.active.name" aria-label="Workflow name" maxlength="120" @change="rename(($event.target as HTMLInputElement).value)">

        <section>
          <h2>Starts</h2>
          <PWorkflowTriggers :triggers="store.draftTriggers" :events="events" @update:triggers="setTriggers" />
        </section>

        <section>
          <h2>Do this</h2>
          <p v-for="(problem, index) in wide" :key="index" class="p-wf__problem" role="status">{{ problem.message }}</p>
          <PWorkflowSteps
            v-model:open="selected"
            :steps="store.draft"
            :nodes="store.nodes"
            :problems="store.problems"
            :states="!store.dirty && focused && focused.version === store.active.version ? focused.state : undefined"
            @update:steps="setSteps"
          />
        </section>

        <section class="p-wf__below">
          <h2>{{ tab === 'runs' ? 'What it did' : 'Earlier versions' }}</h2>
          <PWorkflowRuns v-if="tab === 'runs'" @focus="focused = $event" />
          <PWorkflowVersions v-else :workflow="store.active" />
        </section>
      </div>
    </template>
  </PMainPanel>
</template>

<style scoped>
.p-wf__bar {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 6px;
  min-height: 56px;
  padding: 10px 16px 10px 14px;
}

.p-wf__bar > span {
  flex: 1;
}

.p-wf__back {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 32px;
  padding: 0 10px 0 6px;
  border-radius: var(--r-2);
  font-size: 13px;
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-wf__back:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-wf__back:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-wf__on {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  padding: 0 8px;
  font-size: 13px;
  color: var(--fg-muted);
}

.p-wf {
  flex: 1;
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 32px;
  padding: 20px 40px 80px;
}

.p-wf > * {
  flex: none;
  width: 100%;
  max-width: 680px;
  margin-inline: auto;
}

.p-wf__name {
  padding: 0;
  border: 0;
  outline: none;
  background: transparent;
  font-family: var(--font-display);
  font-size: 28px;
  font-weight: 500;
  letter-spacing: -0.025em;
  line-height: 1.25;
  text-overflow: ellipsis;
  color: var(--fg);
}

.p-wf h2 {
  margin: 0 0 8px;
  font-size: 13px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-wf__problem {
  margin: 0 0 8px;
  font-size: 13px;
  color: var(--err);
}

.p-wf__below {
  margin-top: 8px;
}

@media (max-width: 639.98px) {
  .p-wf {
    padding: 12px 16px 48px;
  }
}
</style>
