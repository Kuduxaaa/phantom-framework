/**
 * Operation plans, read only: the list, and for the open one its graph,
 * what is ready, its progress and its attack paths. The backend's
 * `plan.updated` reads the open plan and the list again, so a plan an
 * agent is driving moves on the page without polling.
 */

import { defineStore } from 'pinia'
import { ref } from 'vue'
import { realtime } from '@/api/realtime'
import { plansApi } from '@/api/resources'
import type { AttackPaths, Plan, PlanFrontier, PlanProgress } from '@/api/planTypes'

export interface PlanDetail {
  plan:     Plan
  frontier: PlanFrontier
  progress: PlanProgress
  paths:    AttackPaths
}

export const usePlansStore = defineStore('plans', () => {
  const items = ref<Plan[]>([])
  const ready = ref(false)
  const current = ref<PlanDetail | null>(null)

  let wanted: number | null = null

  /**
   * Read the list.
   */
  async function load(): Promise<void> {
    items.value = await plansApi.list()
    ready.value = true
  }

  /**
   * Read one plan with everything the page shows; `null` closes it. A
   * read that another one overtook is dropped.
   */
  async function open(id: number | null): Promise<void> {
    wanted = id

    if (id === null) {
      current.value = null

      return
    }

    const [plan, frontier, progress, paths] = await Promise.all([plansApi.get(id), plansApi.frontier(id), plansApi.progress(id), plansApi.attackPaths(id)])

    if (wanted === id) {
      current.value = { plan, frontier, progress, paths }
    }
  }

  realtime.on('plan.updated', (message) => {
    const planId = (message.data as { plan_id?: number } | undefined)?.plan_id

    if (ready.value) {
      void load().catch(() => undefined)
    }

    if (wanted !== null && planId === wanted) {
      void open(wanted).catch(() => undefined)
    }
  })

  return { items, ready, current, load, open }
})
