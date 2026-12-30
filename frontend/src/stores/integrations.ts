/**
 * Slack and Linear with their state (Settings › Integrations). Read once
 * and kept, so a finding knows whether Linear is connected without
 * asking again; every change made in Settings puts the service's new
 * state here.
 */

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { integrationsApi } from '@/api/resources'
import type { Integration, IntegrationKind } from '@/api/integrationTypes'

export const useIntegrationsStore = defineStore('integrations', () => {
  const items = ref<Integration[] | null>(null)
  const loadError = ref<string | null>(null)

  let pending: Promise<void> | null = null

  const linear = computed<Integration | null>(() => items.value?.find((item) => item.kind === 'linear') ?? null)

  /**
   * Read both services; calls made while one is running share it.
   */
  function load(): Promise<void> {
    pending ??= integrationsApi.list()
      .then((list) => {
        items.value = list
        loadError.value = null
      })
      .catch((error: unknown) => {
        loadError.value = error instanceof Error ? error.message : String(error)
      })
      .finally(() => {
        pending = null
      })

    return pending
  }

  /**
   * Read them unless they are known already.
   */
  async function ensure(): Promise<void> {
    if (items.value === null) {
      await load()
    }
  }

  /**
   * Keep the state a change returned.
   */
  function put(item: Integration): void {
    items.value = (items.value ?? []).some((known) => known.kind === item.kind)
      ? (items.value ?? []).map((known) => (known.kind === item.kind ? item : known))
      : [...(items.value ?? []), item]
  }

  /**
   * The service of a kind, when known.
   */
  function of(kind: IntegrationKind): Integration | null {
    return items.value?.find((item) => item.kind === kind) ?? null
  }

  return { items, loadError, linear, load, ensure, put, of }
})
