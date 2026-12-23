/**
 * The state of the provider composer: the fields, the local host and
 * port confirmation (reset whenever they change; the address itself says
 * whether it is local), the credential typed
 * this time (sent once, never read back), the grants and the grants
 * allowed without asking, and the payloads the API takes.
 */

import { computed, ref, watch } from 'vue'
import type { Grants } from '@/api/connectionsTypes'
import type { Provider, ProviderCreate, ProviderPreset, ProviderSettings } from '@/api/providerTypes'
import { t } from '@/i18n'
import { askingGrants, draftFrom, draftOf, draftProblem, endpointOf, modeOf, numberOrNull, secretRequired, type ProviderDraft } from '@/utils/connections/providers'

export function useProviderForm() {
  const draft = ref<ProviderDraft | null>(null)
  const preset = ref<ProviderPreset | null>(null)
  const original = ref<Provider | null>(null)
  const confirmed = ref<boolean>(false)
  const grants = ref<Grants>({})
  const autoApprove = ref<string[]>([])

  const endpoint = computed(() => (draft.value ? endpointOf(draft.value.baseUrl) : null))
  const authorised = computed(() => (original.value?.mode === 'local' ? `${original.value.local_host}:${original.value.local_port}` : null))
  const target = computed(() => (endpoint.value ? `${endpoint.value.host}:${endpoint.value.port}` : null))
  const needsConfirm = computed(() => draft.value?.mode === 'local' && target.value !== authorised.value)

  const problem = computed<string | null>(() => {
    if (!draft.value) {
      return t('ai.flow.chooseProvider')
    }

    return draftProblem(draft.value, confirmed.value || !needsConfirm.value, secretRequired(preset.value, draft.value.baseUrl), original.value !== null)
  })

  const choices = computed<string[]>(() => askingGrants(grants.value))

  watch(target, () => {
    confirmed.value = false

    const mode = draft.value ? modeOf(draft.value.baseUrl) : null

    if (draft.value && mode) {
      draft.value.mode = mode
    }
  })

  watch(choices, (allowed) => {
    autoApprove.value = autoApprove.value.filter((key) => allowed.includes(key))
  })

  /**
   * Start a new provider from a preset.
   */
  function start(next: ProviderPreset, defaults: Grants): void {
    preset.value = next
    original.value = null
    draft.value = draftFrom(next)
    grants.value = defaults
    autoApprove.value = []
    confirmed.value = false
  }

  /**
   * Edit an existing provider.
   */
  function edit(provider: Provider, presets: ProviderPreset[]): void {
    original.value = provider
    preset.value = presets.find((item) => item.kind === provider.kind) ?? null
    draft.value = draftOf(provider)
    grants.value = { ...provider.grants }
    autoApprove.value = [...provider.auto_approve]
    confirmed.value = false
  }

  /**
   * Forget everything (the composer closed).
   */
  function clear(): void {
    draft.value = null
    preset.value = null
    original.value = null
  }

  function settings(): ProviderSettings {
    const value = draft.value!

    return {
      display_name:               value.displayName.trim(),
      base_url:                   value.baseUrl.trim(),
      mode:                       value.mode,
      local_confirmed:            value.mode === 'local' && (confirmed.value || !needsConfirm.value),
      model:                      value.model.trim() || null,
      context_limit:              numberOrNull(value.contextLimit),
      max_output_tokens:          numberOrNull(value.maxOutput) ?? 2048,
      timeout_seconds:            numberOrNull(value.timeout) ?? 60,
      price_input_per_mtok:       numberOrNull(value.priceIn),
      price_output_per_mtok:      numberOrNull(value.priceOut),
      budget_conversation_tokens: numberOrNull(value.budgetConversation),
      budget_daily_tokens:        numberOrNull(value.budgetDaily),
    }
  }

  /**
   * The body of a new provider (with the credential typed now).
   */
  function createPayload(): ProviderCreate {
    const secret = draft.value!.secret.trim()

    return { ...settings(), kind: draft.value!.kind, display_name: draft.value!.displayName.trim(), base_url: draft.value!.baseUrl.trim(), ...(secret ? { secret } : {}) }
  }

  return { draft, preset, original, confirmed, grants, autoApprove, endpoint, target, needsConfirm, problem, choices, start, edit, clear, settings, createPayload }
}

export type ProviderForm = ReturnType<typeof useProviderForm>
