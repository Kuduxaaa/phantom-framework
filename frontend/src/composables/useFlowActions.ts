/**
 * Actions available on a captured request, shared by the history context
 * menu, keyboard shortcuts and the detail panel.
 *
 * Every action goes through the backend: scope changes update the vault,
 * scanning creates (or reuses) a target, which the backend checks against
 * scope, and cURL export reads the stored exchange.
 */

import { proxyApi } from '@/api/resources'
import type { FlowDetail } from '@/api/types'
import { useProxyStore } from '@/stores/proxy'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import type { ProxyEntry } from '@/types'
import { curlCommand } from '@/utils/httpMessage'
import { maskText } from '@/utils/secrets'

export interface FlowActions {
  load:            (entry: ProxyEntry) => Promise<FlowDetail>
  copyUrl:         (entry: ProxyEntry, withSecrets?: boolean) => Promise<void>
  copyCurl:        (entry: ProxyEntry, withSecrets?: boolean) => Promise<void>
  addToScope:      (host: string) => Promise<void>
  excludeHost:     (host: string) => Promise<void>
  removeFromScope: (host: string) => Promise<void>
  scanHost:        (entry: Pick<ProxyEntry, 'host'>) => Promise<void>
}

type ScopeLists = { in: string[]; out: string[] }

/**
 * Absolute URL of a history row, with the port only when it is not the
 * scheme's default.
 */
export function entryUrl(entry: ProxyEntry): string {
  const defaultPort = entry.scheme === 'https' ? 443 : 80
  const netloc = entry.port && entry.port !== defaultPort ? `${entry.host}:${entry.port}` : entry.host

  return `${entry.scheme}://${netloc}${entry.path}`
}

/**
 * Bind the actions to the active vault's stores.
 */
export function useFlowActions(): FlowActions {
  const proxy = useProxyStore()
  const targets = useTargetsStore()
  const ui = useUiStore()
  const vaults = useVaultsStore()

  async function load(entry: ProxyEntry): Promise<FlowDetail> {
    if (proxy.detail?.id === entry.id) {
      return proxy.detail
    }

    if (vaults.activeId === null) {
      throw new Error('The workspace is not ready yet')
    }

    return proxyApi.flow(vaults.activeId, entry.id)
  }

  async function copy(text: string, message: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text)
      ui.notify(message)
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Copies are exports: secrets are redacted unless the user explicitly
   * asks for them, independently of what any viewer currently reveals.
   */
  async function copyUrl(entry: ProxyEntry, withSecrets = false): Promise<void> {
    const url = entryUrl(entry)
    const text = withSecrets ? url : maskText(url)

    await copy(text, text === url ? 'Copied URL' : 'Copied URL with secrets redacted')
  }

  async function copyCurl(entry: ProxyEntry, withSecrets = false): Promise<void> {
    try {
      const { command, binary } = curlCommand(await load(entry))
      const text = withSecrets ? command : maskText(command)
      const notes = [binary && 'binary body left out', text !== command && 'secrets redacted'].filter(Boolean)

      await copy(text, notes.length ? `Copied cURL command (${notes.join(', ')})` : 'Copied cURL command')
    } catch (error) {
      ui.fail(error)
    }
  }

  /**
   * Change the active vault's scope lists and say what changed. The scope
   * flag of requests already in history was decided at capture time and
   * is not rewritten.
   */
  async function editScope(change: (rules: ScopeLists) => ScopeLists, message: string): Promise<void> {
    const vault = vaults.active

    if (!vault) {
      return
    }

    try {
      await vaults.update(vault.id, { scope_rules: change({ in: [...vault.scope_rules.in], out: [...vault.scope_rules.out] }) })
      ui.notify(vault.scope_enabled ? message : `${message} (scope is off)`)
    } catch (error) {
      ui.fail(error)
    }
  }

  async function addToScope(host: string): Promise<void> {
    await editScope(
      (rules) => ({ in: rules.in.includes(host) ? rules.in : [...rules.in, host], out: rules.out.filter((rule) => rule !== host) }),
      `${host} added to scope`,
    )
  }

  async function removeFromScope(host: string): Promise<void> {
    await editScope((rules) => ({ in: rules.in.filter((rule) => rule !== host), out: rules.out }), `${host} removed from scope`)
  }

  async function excludeHost(host: string): Promise<void> {
    await editScope(
      (rules) => ({ in: rules.in.filter((rule) => rule !== host), out: rules.out.includes(host) ? rules.out : [...rules.out, host] }),
      `${host} excluded from scope`,
    )
  }

  /**
   * Open the scan panel for the request's host, creating the target first
   * when the vault does not have it yet.
   */
  async function scanHost(entry: Pick<ProxyEntry, 'host'>): Promise<void> {
    try {
      const existing = targets.items.find((target) => target.identifier === entry.host)
      const target = existing ?? (await targets.create({ identifier: entry.host, target_type: 'WEB' }))

      ui.open('scan', { targetId: target.id })
    } catch (error) {
      ui.fail(error)
    }
  }

  return { load, copyUrl, copyCurl, addToScope, excludeHost, removeFromScope, scanHost }
}
