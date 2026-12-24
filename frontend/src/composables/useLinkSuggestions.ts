/**
 * Suggestions for the reference being typed (`[[`, `[[fin`,
 * `[[finding:sto`). Without a kind it offers the kinds plus matching
 * notes, findings and targets; with a kind it searches that kind through
 * the existing APIs and stores. Searches are debounced and the newest
 * one wins.
 */

import { ref, watch, type Ref } from 'vue'
import { comparerApi, filesApi, intruderApi, notesApi, payloadsApi, proxyApi, repeaterApi } from '@/api/resources'
import type { NoteLinkKind } from '@/api/notesTypes'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import { useTargetsStore } from '@/stores/targets'
import { useWorkspaceStore } from '@/stores/workspace'
import { LINK_KINDS, type LinkQuery } from '@/utils/notes/links'

export interface LinkSuggestion {
  key:   string
  kind:  NoteLinkKind | null
  id:    number | null
  label: string
  sub:   string
}

const LIMIT = 8

function matches(text: string, query: string): boolean {
  return text.toLowerCase().includes(query.trim().toLowerCase())
}

export function useLinkSuggestions(context: Ref<LinkQuery | null>, currentNoteId: Ref<number | null>) {
  const workspace = useWorkspaceStore()
  const targets = useTargetsStore()
  const findings = useFindingsStore()
  const scans = useScansStore()

  const items = ref<LinkSuggestion[]>([])
  const loading = ref<boolean>(false)

  let timer: number | undefined
  let generation = 0

  function item(kind: NoteLinkKind, id: number, label: string, sub = ''): LinkSuggestion {
    return { key: `${kind}:${id}`, kind, id, label, sub }
  }

  function local(kind: NoteLinkKind, query: string): LinkSuggestion[] {
    if (kind === 'target') {
      return targets.items.filter((target) => matches(target.identifier, query)).map((target) => item('target', target.id, target.identifier, 'Target'))
    }

    if (kind === 'finding') {
      return findings.items.filter((finding) => matches(finding.title, query)).map((finding) => item('finding', finding.id, finding.title, finding.severity.toLowerCase()))
    }

    if (kind === 'scan') {
      return scans.items
        .filter((scan) => matches(`${scan.engines.join(' ')} ${scan.target_identifier}`, query))
        .map((scan) => item('scan', scan.id, `${scan.engines.join(' + ') || 'Scan'} on ${scan.target_identifier}`, `#${scan.id}`))
    }

    return []
  }

  async function remote(kind: NoteLinkKind, query: string): Promise<LinkSuggestion[]> {
    switch (kind) {
      case 'flow':
        return (await proxyApi.flows({ search: query.trim() || undefined, limit: LIMIT }))
          .map((flow) => item('flow', flow.id, `${flow.method} ${flow.host}${flow.path}`, `#${flow.id} · ${flow.status_code ?? 'no response'}`))
      case 'note':
        return (await notesApi.list({ search: query.trim() || undefined, limit: LIMIT })).items
          .filter((note) => note.id !== currentNoteId.value)
          .map((note) => item('note', note.id, note.title, 'Note'))
      case 'payloads':
        return (await payloadsApi.collections({ search: query.trim() || undefined }))
          .map((collection) => item('payloads', collection.id, collection.name, `${collection.item_count} payloads`))
      case 'attack':
        return (await intruderApi.list()).filter((attack) => matches(attack.name, query)).map((attack) => item('attack', attack.id, attack.name, attack.status))
      case 'repeater':
        return (await repeaterApi.tabs())
          .filter((tab) => matches(`${tab.name ?? ''} ${tab.request_line ?? ''}`, query))
          .map((tab) => item('repeater', tab.id, tab.name ?? tab.request_line ?? `Repeater tab ${tab.id}`, 'Repeater'))
      case 'comparison':
        return (await comparerApi.list())
          .filter((comparison) => matches(comparison.title ?? '', query))
          .map((comparison) => item('comparison', comparison.id, comparison.title ?? `Comparison ${comparison.id}`, 'Comparison'))
      case 'file':
        return (await filesApi.list({ search: query.trim() || undefined, limit: LIMIT })).items
          .filter((file) => file.note_id === null || file.note_id !== currentNoteId.value)
          .map((file) => item('file', file.id, file.name, file.note_id !== null ? 'Note file' : file.kind))
      default:
        return local(kind, query)
    }
  }

  async function search(next: LinkQuery | null): Promise<void> {
    const run = ++generation

    if (!next || !workspace.ready) {
      items.value = []

      return
    }

    if (next.kind === null) {
      const kinds = LINK_KINDS.filter((entry) => matches(entry.kind, next.query) || matches(entry.label, next.query))
        .map((entry) => ({ key: `kind:${entry.kind}`, kind: entry.kind, id: null, label: `${entry.label}…`, sub: `[[${entry.kind}:` }))
      const quick = next.query.trim() ? [...local('finding', next.query), ...local('target', next.query)] : []

      items.value = [...kinds, ...quick].slice(0, LIMIT + 4)

      return
    }

    loading.value = true

    try {
      const found = await remote(next.kind, next.query)

      if (run === generation) {
        items.value = found.slice(0, LIMIT)
      }
    } catch {
      if (run === generation) {
        items.value = []
      }
    } finally {
      if (run === generation) {
        loading.value = false
      }
    }
  }

  watch(context, (next) => {
    window.clearTimeout(timer)
    timer = window.setTimeout(() => void search(next), next?.kind ? 180 : 0)
  }, { deep: true })

  return { items, loading }
}
