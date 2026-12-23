/**
 * Workspace Context: modules describe what they show with
 * `useContextPart`, and `useWorkspaceContextPublisher` (mounted once, in
 * the app layout) publishes the merged context of this window over the
 * existing WebSocket: one window id per tab (sessionStorage), a
 * `replace` on every page switch and (re)connect, debounced `patch`es
 * for the rest, and the server's `context.ack`, `context.resync` and
 * `context.error` handled (`docs/design/workspace-context.md`).
 */

import { onScopeDispose, watch } from 'vue'
import { useRoute } from 'vue-router'
import { realtime } from '@/api/realtime'
import type { ContextReply } from '@/api/bridgeTypes'
import { ContextPublisher } from '@/utils/agent/contextPublisher'
import { viewOfPath } from '@/utils/navItems'
import { useVaultsStore } from '@/stores/vaults'
import { useWorkspaceContextStore, type PartGetter } from '@/stores/workspaceContext'

const WINDOW_KEY = 'phantom.context.window'

interface WindowIdentity {
  id:      string
  version: number
}

/**
 * This tab's window id and last version, kept for the tab's life.
 */
export function windowIdentity(storage: Pick<Storage, 'getItem' | 'setItem'> | null): WindowIdentity {
  try {
    const saved = JSON.parse(storage?.getItem(WINDOW_KEY) ?? 'null') as WindowIdentity | null

    if (saved && /^[A-Za-z0-9_-]{1,64}$/.test(saved.id) && Number.isInteger(saved.version)) {
      return saved
    }
  } catch {
    return { id: `w-${Math.random().toString(36).slice(2, 12)}`, version: 0 }
  }

  const fresh = { id: `w-${Math.random().toString(36).slice(2, 12)}`, version: 0 }

  storage?.setItem(WINDOW_KEY, JSON.stringify(fresh))

  return fresh
}

/**
 * Contribute a part of the screen while the calling component is
 * mounted. The getter is reactive: whatever it reads re-publishes.
 */
export function useContextPart(id: string, getter: PartGetter): void {
  const store = useWorkspaceContextStore()

  store.register(id, getter)

  onScopeDispose(() => store.unregister(id, getter))
}

/**
 * Publish this window's context. Call once.
 */
export function useWorkspaceContextPublisher(): void {
  const store = useWorkspaceContextStore()
  const vaults = useVaultsStore()
  const route = useRoute()

  const storage = typeof sessionStorage === 'undefined' ? null : sessionStorage
  const identity = windowIdentity(storage)

  store.windowId = identity.id

  const publisher = new ContextPublisher({
    window:      identity.id,
    version:     identity.version,
    send:        (frame) => realtime.publish(frame),
    saveVersion: (version) => storage?.setItem(WINDOW_KEY, JSON.stringify({ id: identity.id, version })),
  })

  function settle(): void {
    store.status = publisher.status
    store.error = publisher.error
  }

  watch(
    () => [vaults.activeId, route.path, route.matched.length] as const,
    ([vaultId, path, matched]) => {
      if (!matched) {
        return
      }

      const segment = viewOfPath(path)

      store.base = { vault_id: vaultId, module: segment, page: segment }
      store.shareText(null)
    },
    { immediate: true },
  )

  watch(() => store.context, (context) => {
    publisher.update(context)
    settle()
  }, { immediate: true, deep: true })

  const off = [
    realtime.on('hello', () => (publisher.reconnected(), settle())),
    ...['context.ack', 'context.resync', 'context.error'].map((type) => realtime.on(type, (message) => {
      publisher.reply(type, (message.data ?? {}) as ContextReply)
      settle()
    })),
  ]

  onScopeDispose(() => off.forEach((stop) => stop()))
}
