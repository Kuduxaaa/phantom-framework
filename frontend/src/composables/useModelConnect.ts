/**
 * Connecting a model with as little as it needs: which provider, its key
 * (or the local address, allowed by the user), the model, and one of
 * three levels of access. Everything else keeps its default and stays in
 * Settings → AI & Agents. Used by the onboarding and by an agent page
 * without an agent; saving is `useProviderFlow`.
 */

import { computed, ref } from 'vue'
import type { Provider, ProviderPreset } from '@/api/providerTypes'
import { useProviderFlow } from '@/composables/useProviderFlow'
import { useConnectionsStore } from '@/stores/connections'

export type ModelAccess = 'read_only' | 'research_assistant' | 'full_access'

export function useModelConnect() {
  const connections = useConnectionsStore()
  const flow = useProviderFlow()

  const access = ref<ModelAccess>('research_assistant')

  const picked = computed<boolean>(() => flow.form.draft.value !== null)
  const ready = computed<boolean>(() => picked.value && flow.form.problem.value === null && Boolean(flow.form.draft.value?.model.trim()) && !flow.saving.value)

  function pick(preset: ProviderPreset): void {
    access.value = 'research_assistant'
    flow.pick(preset)
  }

  /**
   * Save the provider with the chosen access.
   */
  async function submit(): Promise<Provider | null> {
    const preset = connections.model?.presets.find((item) => item.key === access.value)

    if (!ready.value || !preset) {
      return null
    }

    flow.form.grants.value = { ...preset.grants }

    return flow.submit()
  }

  return { form: flow.form, saving: flow.saving, error: flow.error, access, picked, ready, pick, clear: flow.clear, submit }
}

export type ModelConnect = ReturnType<typeof useModelConnect>
