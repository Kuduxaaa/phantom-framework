/**
 * What the first step of the onboarding asks: the domain to test and
 * optional scope rules (one pattern per line). `submit` creates the
 * workspace named after the domain (an address with a port puts only that
 * port in scope); exclusions given without inclusions
 * are added afterwards, so the default scope of the domain is kept.
 */

import { computed, ref } from 'vue'
import type { Vault } from '@/types'
import { t } from '@/i18n'
import { useVaultsStore } from '@/stores/vaults'
import { checkScopePattern } from '@/utils/scopePatterns'
import { hostOf, portOf } from '@/utils/hostInput'

/**
 * Split a textarea into one pattern per non-empty line.
 */
function lines(value: string): string[] {
  return value
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const check = checkScopePattern(line)

      return 'pattern' in check ? check.pattern : line
    })
}

export function useVaultForm() {
  const vaults = useVaultsStore()

  const targetDomain = ref<string>('')
  const scopeIn = ref<string>('')
  const scopeOut = ref<string>('')
  const submitting = ref<boolean>(false)
  const error = ref<string | null>(null)

  const valid = computed<boolean>(() => hostOf(targetDomain.value) !== '')
  const canSubmit = computed<boolean>(() => valid.value && !submitting.value)

  const touched = computed<boolean>(() =>
    [targetDomain, scopeIn, scopeOut].some((field) => field.value.trim() !== ''),
  )

  /**
   * Empty every field.
   */
  function reset(): void {
    targetDomain.value = ''
    scopeIn.value = ''
    scopeOut.value = ''
    error.value = null
  }

  /**
   * Create the vault; on failure keep the message and return null.
   */
  async function submit(): Promise<Vault | null> {
    if (!canSubmit.value) {
      return null
    }

    submitting.value = true
    error.value = null

    const host = hostOf(targetDomain.value)
    const port = portOf(targetDomain.value)
    const typed = lines(scopeIn.value)
    const rulesIn = typed.length || port === null ? typed : [`${host}:${port}`]
    const rulesOut = lines(scopeOut.value)

    try {
      let vault = await vaults.create({
        name:          host,
        platform:      'custom',
        target_domain: host,
        scope_rules:   rulesIn.length ? { in: rulesIn, out: rulesOut } : undefined,
      })

      if (!rulesIn.length && rulesOut.length) {
        vault = await vaults.update(vault.id, { scope_rules: { in: vault.scope_rules.in, out: rulesOut } })
      }

      return vault
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : t('shell.newVault.failed')

      return null
    } finally {
      submitting.value = false
    }
  }

  return { targetDomain, scopeIn, scopeOut, submitting, error, valid, canSubmit, touched, reset, submit }
}

export type VaultForm = ReturnType<typeof useVaultForm>
