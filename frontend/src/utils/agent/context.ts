/**
 * Building the workspace context the interface publishes
 * (`docs/design/workspace-context.md`): the parts modules contribute are
 * merged into one description of the screen, bounded to the schema's
 * limits (references and light summaries only, never bodies), and
 * compared with what was sent last to choose between a `replace` (page
 * changed) and a `patch` of the parts that changed.
 */

import type { BridgeRef, ContextScalar, SelectedText, VisibleItem, WorkspaceContext } from '@/api/bridgeTypes'

export const LIMITS = {
  open:        20,
  selected:    100,
  text:        4_000,
  visible:     50,
  keys:        20,
  summaryKeys: 8,
  value:       200,
  bytes:       24_000,
} as const

export interface ContextPart {
  module?:    string
  page?:      string
  open?:      BridgeRef[]
  selection?: { refs?: BridgeRef[]; text?: SelectedText | null }
  visible?:   { items: VisibleItem[]; total?: number } | null
  filters?:   Record<string, ContextScalar | ContextScalar[] | undefined>
  state?:     Record<string, ContextScalar | undefined>
}

export interface ContextBase {
  module:   string
  page:     string
}

export type ContextChange =
  | { kind: 'replace'; context: WorkspaceContext }
  | { kind: 'patch'; patch: Partial<WorkspaceContext> }
  | { kind: 'none' }

const PATCH_KEYS = ['open', 'selection', 'visible', 'filters', 'state'] as const

function scalar(value: unknown): ContextScalar | undefined {
  if (value === null || typeof value === 'boolean' || (typeof value === 'number' && Number.isFinite(value))) {
    return value as ContextScalar
  }

  return typeof value === 'string' ? value.slice(0, LIMITS.value) : undefined
}

function flat<T>(value: Record<string, unknown> | undefined, keys: number, lists: boolean): Record<string, T> {
  const result: Record<string, unknown> = {}

  for (const [key, item] of Object.entries(value ?? {})) {
    if (Object.keys(result).length >= keys || !key || key.length > 40) {
      continue
    }

    if (lists && Array.isArray(item)) {
      const values = item.map(scalar).filter((entry) => entry !== undefined).slice(0, LIMITS.keys)

      if (values.length) {
        result[key] = values
      }

      continue
    }

    const single = scalar(item)

    if (single !== undefined && single !== '') {
      result[key] = single
    }
  }

  return result as Record<string, T>
}

function refs(list: BridgeRef[] | undefined, limit: number): BridgeRef[] {
  const seen = new Set<string>()

  return (list ?? []).filter((ref) => {
    const key = `${ref.kind}:${ref.id}`
    const fresh = !seen.has(key)

    seen.add(key)

    return fresh
  }).slice(0, limit).map((ref) => ({ kind: ref.kind, id: ref.id, ...(ref.revision_id ? { revision_id: ref.revision_id } : {}) }))
}

/**
 * Merge the parts of the screen, in order: later parts name the module
 * and page, references add up, the last visible list and selected text
 * win, filters and state combine.
 */
export function mergeParts(base: ContextBase, parts: ContextPart[]): WorkspaceContext {
  let module = base.module
  let page = base.page
  let visible: ContextPart['visible'] = null
  let text: SelectedText | null = null

  const open: BridgeRef[] = []
  const selected: BridgeRef[] = []
  const filters: Record<string, unknown> = {}
  const state: Record<string, unknown> = {}

  for (const part of parts) {
    module = part.module ?? module
    page = part.page ?? page
    visible = part.visible !== undefined ? part.visible : visible
    text = part.selection?.text ?? text

    open.push(...(part.open ?? []))
    selected.push(...(part.selection?.refs ?? []))
    Object.assign(filters, part.filters)
    Object.assign(state, part.state)
  }

  return boundContext({
    module,
    page,
    open,
    selection: selected.length || text ? { refs: selected, ...(text ? { text } : {}) } : null,
    visible:   visible ? { items: visible.items, ...(visible.total !== undefined ? { total: visible.total } : {}) } : null,
    filters:   filters as WorkspaceContext['filters'],
    state:     state as WorkspaceContext['state'],
  })
}

function visibleItems(items: VisibleItem[]): VisibleItem[] {
  return refs(items, LIMITS.visible).map((ref) => {
    const source = items.find((item) => item.kind === ref.kind && item.id === ref.id)
    const summary = flat<ContextScalar>(source?.summary, LIMITS.summaryKeys, false)

    return Object.keys(summary).length ? { ...ref, summary } : ref
  })
}

/**
 * Size of a context as sent.
 */
export function contextBytes(context: WorkspaceContext): number {
  return new TextEncoder().encode(JSON.stringify(context)).length
}

/**
 * Bound a context to the schema: counts, key and value lengths, the
 * allowed module and page characters, then the total size (visible rows
 * go first, then selected references, then the selected text).
 */
export function boundContext(context: WorkspaceContext, maxBytes: number = LIMITS.bytes): WorkspaceContext {
  const selectionText = context.selection?.text
  const text = selectionText?.text.trim() ? { text: selectionText.text.slice(0, LIMITS.text), source: refs([selectionText.source], 1)[0]! } : null

  const bounded: WorkspaceContext = {
    module:    context.module ? context.module.toLowerCase().replace(/[^a-z_-]/g, '').slice(0, 40) || null : null,
    page:      context.page ? context.page.toLowerCase().replace(/[^a-z0-9_/-]/g, '').slice(0, 80) || null : null,
    open:      refs(context.open, LIMITS.open),
    selection: context.selection ? { refs: refs(context.selection.refs, LIMITS.selected), ...(text ? { text } : {}) } : null,
    visible:   context.visible ? { items: visibleItems(context.visible.items), ...(context.visible.total !== undefined ? { total: Math.max(0, Math.round(context.visible.total)) } : {}) } : null,
    filters:   flat(context.filters, LIMITS.keys, true),
    state:     flat(context.state, LIMITS.keys, false),
  }

  while (contextBytes(bounded) > maxBytes) {
    if (bounded.visible?.items.length) {
      bounded.visible = { ...bounded.visible, items: bounded.visible.items.slice(0, Math.floor(bounded.visible.items.length / 2)) }
    } else if (bounded.selection?.refs.length) {
      bounded.selection = { ...bounded.selection, refs: bounded.selection.refs.slice(0, Math.floor(bounded.selection.refs.length / 2)) }
    } else if (bounded.selection?.text && bounded.selection.text.text.length > 1) {
      bounded.selection = { ...bounded.selection, text: { ...bounded.selection.text, text: bounded.selection.text.text.slice(0, Math.floor(bounded.selection.text.text.length / 2)) } }
    } else {
      break
    }
  }

  return bounded
}

/**
 * What to send after `previous` to describe `next`: a replace when
 * nothing was sent or the workspace, module or page changed, otherwise a
 * patch of the parts that changed (empty parts as `[]`, `{}` or null, as
 * the schema expects), or nothing.
 */
export function contextChange(previous: WorkspaceContext | null, next: WorkspaceContext): ContextChange {
  if (!previous || previous.module !== next.module || previous.page !== next.page) {
    return { kind: 'replace', context: next }
  }

  const patch: Record<string, unknown> = {}

  for (const key of PATCH_KEYS) {
    if (JSON.stringify(previous[key] ?? null) !== JSON.stringify(next[key] ?? null)) {
      patch[key] = next[key] ?? (key === 'open' ? [] : key === 'filters' || key === 'state' ? {} : null)
    }
  }

  return Object.keys(patch).length ? { kind: 'patch', patch: patch as Partial<WorkspaceContext> } : { kind: 'none' }
}
