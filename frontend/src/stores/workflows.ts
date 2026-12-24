/**
 * Workflows of the active workspace: the list, the node catalogue and
 * templates, the open workflow's runs, and a draft of its steps being
 * edited on the canvas. Runs and definitions update over the realtime
 * channel (`workflow.updated`, `workflow_run.updated`); the draft is
 * saved explicitly, which makes a new version when steps or triggers
 * changed.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { realtime } from '@/api/realtime'
import { workflowsApi } from '@/api/resources'
import type { NodeSpec, Workflow, WorkflowProblem, WorkflowRun, WorkflowStep, WorkflowTemplate, WorkflowTrigger } from '@/api/workflowTypes'
import { useWorkspaceStore } from './workspace'

export const useWorkflowsStore = defineStore('workflows', () => {
  const workspace = useWorkspaceStore()

  const items = ref<Workflow[]>([])
  const nodes = ref<Record<string, NodeSpec>>({})
  const events = ref<string[]>([])
  const templates = ref<WorkflowTemplate[]>([])
  const activeId = ref<number | null>(null)
  const runs = ref<WorkflowRun[]>([])
  const draft = ref<WorkflowStep[]>([])
  const draftTriggers = ref<WorkflowTrigger[]>([])
  const problems = ref<WorkflowProblem[]>([])
  const loading = ref<boolean>(false)

  const active = computed<Workflow | undefined>(() => items.value.find((item) => item.id === activeId.value))
  const dirty = computed<boolean>(() => Boolean(active.value) && (JSON.stringify(draft.value) !== JSON.stringify(active.value!.steps) || JSON.stringify(draftTriggers.value) !== JSON.stringify(active.value!.triggers)))

  async function catalogue(): Promise<void> {
    if (Object.keys(nodes.value).length) {
      return
    }

    const [found, listed] = await Promise.all([workflowsApi.nodes(), workflowsApi.templates()])

    nodes.value = Object.fromEntries(found.nodes.map((node) => [node.kind, node]))
    events.value = found.events
    templates.value = listed
  }

  async function load(): Promise<void> {
    if (!workspace.ready) {
      items.value = []

      return
    }

    loading.value = true

    try {
      await catalogue()
      const listed = await workflowsApi.list()
      const untouched = !dirty.value

      items.value = listed

      if (!listed.some((item) => item.id === activeId.value)) {
        await open(null)
      } else if (untouched) {
        reset(active.value)
      }
    } finally {
      loading.value = false
    }
  }

  function reset(workflow: Workflow | undefined): void {
    draft.value = workflow ? JSON.parse(JSON.stringify(workflow.steps)) as WorkflowStep[] : []
    draftTriggers.value = workflow ? JSON.parse(JSON.stringify(workflow.triggers)) as WorkflowTrigger[] : []
    problems.value = workflow?.problems ?? []
  }

  async function open(id: number | null): Promise<void> {
    activeId.value = id
    reset(active.value)
    runs.value = id !== null && workspace.ready ? await workflowsApi.runs(id) : []
  }

  function upsert(workflow: Workflow): void {
    const index = items.value.findIndex((item) => item.id === workflow.id)

    if (index >= 0) {
      items.value.splice(index, 1, workflow)
    } else {
      items.value.push(workflow)
      items.value.sort((a, b) => a.name.localeCompare(b.name))
    }
  }

  async function check(): Promise<void> {
    if (!active.value) {
      return
    }

    problems.value = (await workflowsApi.check({ name: active.value.name, steps: draft.value, triggers: draftTriggers.value })).problems
  }

  async function save(): Promise<Workflow | undefined> {
    if (!active.value || !workspace.ready) {
      return undefined
    }

    const saved = await workflowsApi.update(active.value.id, { steps: draft.value, triggers: draftTriggers.value })

    upsert(saved)
    reset(saved)

    return saved
  }

  function upsertRun(run: WorkflowRun): void {
    if (run.workflow_id !== activeId.value) {
      return
    }

    const index = runs.value.findIndex((item) => item.id === run.id)

    if (index >= 0) {
      runs.value.splice(index, 1, run)
    } else {
      runs.value.unshift(run)
    }
  }

  async function refreshRun(id: number): Promise<void> {
    if (workspace.ready) {
      upsertRun(await workflowsApi.run(id))
    }
  }

  watch(() => workspace.ready, () => {
    activeId.value = null
    void load()
  })

  realtime.on('workflow.updated', (message) => {
    if (!dirty.value) {
      void load()
    }
  })

  realtime.on('workflow_run.updated', (message) => {
    const data = message.data as { id: number; workflow_id: number }

    if (data.workflow_id === activeId.value) {
      void refreshRun(data.id)
    }
  })

  return { items, nodes, events, templates, activeId, active, runs, draft, draftTriggers, problems, loading, dirty, load, open, reset, check, save, upsert, upsertRun }
})
