/**
 * State of a Bridge token being created or edited: name, description,
 * grants and expiry, filled from a preset or an existing token, and the
 * request body it produces. Holds no secret: the issued plaintext lives
 * only in the composer's result view.
 */

import { computed, ref } from 'vue'
import type { Grants, PermissionModel, TokenCreate, TokenRead, TokenUpdate } from '@/api/connectionsTypes'
import { t } from '@/i18n'
import { normalize } from '@/utils/connections/grants'
import { type ExpiryChoice, expiryFor } from '@/utils/connections/expiry'

export function useTokenForm() {
  const name = ref<string>('')
  const description = ref<string>('')
  const grants = ref<Grants>({})
  const expiry = ref<ExpiryChoice>('90')
  const customDate = ref<string>('')
  const keepExpiry = ref<boolean>(false)
  const original = ref<TokenRead | null>(null)

  /**
   * The chosen expiry: an ISO time, null for never, undefined while a
   * custom date is missing or in the past.
   */
  const expiresAt = computed<string | null | undefined>(() => (keepExpiry.value ? original.value?.expires_at ?? null : expiryFor(expiry.value, customDate.value)))

  const problem = computed<string | null>(() => {
    if (!name.value.trim()) {
      return t('ai.flow.nameRequired')
    }

    if (expiresAt.value === undefined) {
      return t('ai.flow.futureExpiry')
    }

    return null
  })

  /**
   * Start a new token from a preset (the default one unless given), or
   * edit an existing one.
   */
  function reset(model: PermissionModel | null, token: TokenRead | null = null, presetKey: string | null = null, suggested = ''): void {
    const key = presetKey ?? model?.default_preset

    original.value = token
    name.value = token?.name ?? suggested
    description.value = token?.description ?? ''
    grants.value = token ? normalize(token.grants) : normalize(model?.presets.find((item) => item.key === key)?.grants ?? {})
    expiry.value = token ? (token.expires_at ? 'custom' : 'never') : '90'
    customDate.value = token?.expires_at ? token.expires_at.slice(0, 10) : ''
    keepExpiry.value = token !== null
  }

  /**
   * The body of a new token.
   */
  function createPayload(): TokenCreate {
    return {
      name:        name.value.trim(),
      description: description.value.trim() || null,
      grants:      normalize(grants.value),
      expires_at:  expiresAt.value ?? null,
    }
  }

  /**
   * The changes of an edited token.
   */
  function updatePayload(): TokenUpdate {
    const body: TokenUpdate = {
      name:        name.value.trim(),
      description: description.value.trim() || null,
      grants:      normalize(grants.value),
    }

    if (!keepExpiry.value) {
      body.expires_at = expiresAt.value ?? null
    }

    return body
  }

  return { name, description, grants, expiry, customDate, keepExpiry, original, expiresAt, problem, reset, createPayload, updatePayload }
}

export type TokenForm = ReturnType<typeof useTokenForm>
