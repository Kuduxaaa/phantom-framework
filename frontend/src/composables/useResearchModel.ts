/**
 * The model scans research with, in the new-scan form. Starting a scan
 * with a provider the user has not agreed to yet is the agreement, so the
 * form says once what goes where; afterwards the choice is kept and
 * nothing is said.
 */

import { computed, ref } from 'vue'
import type { ResearchModel } from '@/api/researchTypes'
import { researchApi } from '@/api/resources'
import { t } from '@/i18n'
import { useProvidersStore } from '@/stores/providers'
import { modelName } from '@/utils/agent/models'

export function useResearchModel() {
  const providers = useProvidersStore()

  const saved = ref<ResearchModel | null>(null)
  const choice = ref<string>('')

  const usable = computed(() => providers.items.filter((item) => item.enabled))

  const models = computed(() => usable.value.flatMap((provider) => {
    const known = providers.models[provider.id] ?? []
    const kept = saved.value?.provider_id === provider.id ? saved.value.model : null
    const ids = [...new Set([kept, provider.model, ...known.map((model) => model.id)])].filter((id): id is string => Boolean(id))

    return ids.map((id) => ({ value: `${provider.id}|${id}`, label: modelName(known.find((model) => model.id === id), id) ?? id }))
  }))

  const options = computed(() => [{ value: '', label: t('scans.more.noModel') }, ...models.value])

  const provider = computed(() => (choice.value ? providers.byId(Number(choice.value.split('|')[0])) : undefined))

  /**
   * The chosen provider has not been agreed to yet.
   */
  const asks = computed<boolean>(() => Boolean(provider.value) && saved.value?.provider_id !== provider.value?.id)

  async function load(): Promise<void> {
    try {
      const [state] = await Promise.all([researchApi.model(), providers.load()])

      saved.value = state
      choice.value = state.ready ? `${state.provider_id}|${state.model}` : state.decided ? '' : models.value[0]?.value ?? ''
    } catch {
      saved.value = null
      choice.value = ''
    }
  }

  /**
   * Ask each provider which models it has, for the list.
   */
  function discover(): void {
    usable.value.filter((item) => !providers.models[item.id]).forEach((item) => void providers.discover(item.id).catch(() => undefined))
  }

  /**
   * Keep the choice, when it is a new one. Without a connected model there
   * is nothing to decide, so the question stays open for later.
   */
  async function save(): Promise<void> {
    const kept = saved.value?.ready ? `${saved.value.provider_id}|${saved.value.model}` : ''

    if (!saved.value || (choice.value === kept && (choice.value || saved.value.decided)) || (!choice.value && !models.value.length)) {
      return
    }

    saved.value = await researchApi.setModel(provider.value
      ? { provider_id: provider.value.id, model: choice.value.slice(choice.value.indexOf('|') + 1), confirm_sharing: true }
      : { provider_id: null })
  }

  return { choice, options, models, provider, asks, load, discover, save }
}
