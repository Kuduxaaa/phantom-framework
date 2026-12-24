/**
 * Adding or editing a Bridge connection in the AI composer: which
 * client it is for (Claude Code over the live channel, Codex, another
 * MCP client, or a custom Bridge client), then its name, permissions and
 * expiry, then the token, issued for every workspace. The issued plaintext
 * goes straight to the composer's result view and is not kept here.
 * The client choices are worded in the interface language.
 */

import { ref } from 'vue'
import type { TokenIssued, TokenRead } from '@/api/connectionsTypes'
import { t } from '@/i18n'
import { useConnectionsStore } from '@/stores/connections'
import type { BridgeClient } from './useAiComposer'
import { useTokenForm } from './useTokenForm'

export interface ClientChoice {
  key:         BridgeClient
  title:       string
  line:        string
  name:        string
  placeholder: string
  preset:      string
}

/**
 * The clients a Bridge connection can be made for, in the active language.
 */
export function bridgeClients(): ClientChoice[] {
  return [
    {
      key:         'claude_code',
      title:       'Claude Code',
      line:        t('ai.clients.claudeCode.line'),
      name:        'Claude Code',
      placeholder: t('ai.clients.claudeCode.placeholder'),
      preset:      'research_assistant',
    },
    {
      key:         'codex',
      title:       'Codex',
      line:        t('ai.clients.codex.line'),
      name:        'Codex',
      placeholder: t('ai.clients.codex.placeholder'),
      preset:      'read_only',
    },
    {
      key:         'mcp',
      title:       t('ai.clients.mcp.title'),
      line:        t('ai.clients.mcp.line'),
      name:        t('ai.clients.mcp.name'),
      placeholder: t('ai.clients.mcp.placeholder'),
      preset:      'read_only',
    },
    {
      key:         'custom',
      title:       t('ai.clients.custom.title'),
      line:        t('ai.clients.custom.line'),
      name:        t('ai.clients.custom.name'),
      placeholder: t('ai.clients.custom.placeholder'),
      preset:      'read_only',
    },
  ]
}

export function useBridgeFlow() {
  const connections = useConnectionsStore()
  const form = useTokenForm()

  const client = ref<BridgeClient | null>(null)
  const saving = ref<boolean>(false)
  const error = ref<string | null>(null)

  /**
   * Choose the client and fill the form for it.
   */
  function choose(next: BridgeClient): void {
    const choice = bridgeClients().find((item) => item.key === next)!

    client.value = next
    error.value = null
    form.reset(connections.model, null, choice.preset, choice.name)
  }

  /**
   * Edit an existing token.
   */
  function edit(token: TokenRead): void {
    client.value = null
    error.value = null
    form.reset(connections.model, token)
  }

  /**
   * Back to the client choice.
   */
  function clear(): void {
    client.value = null
    error.value = null
  }

  /**
   * Create the token (the issued plaintext), or save the edited one
   * (null). Failures keep the error and return undefined.
   */
  async function submit(): Promise<TokenIssued | null | undefined> {
    if (form.problem.value || saving.value) {
      return undefined
    }

    saving.value = true
    error.value = null

    try {
      if (form.original.value) {
        await connections.update(form.original.value.id, form.updatePayload())

        return null
      }

      return await connections.create(form.createPayload())
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : t('ai.flow.tokenFailed')

      return undefined
    } finally {
      saving.value = false
    }
  }

  return { form, client, saving, error, choose, edit, clear, submit }
}

export type BridgeFlow = ReturnType<typeof useBridgeFlow>
