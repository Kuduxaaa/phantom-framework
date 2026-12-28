/**
 * State of checking source code from a saved Git repository: the list
 * of saved repositories, adding one (over HTTPS with a username and
 * token, or over SSH with a private key, either optional for a public
 * repository), the ref to read, its dry-run preview, and the check
 * itself, which creates findings from what it saw. Mirrors
 * useSourceCheck.ts, which does the same for an uploaded zip.
 */

import { ref } from 'vue'
import type { CodeSource, FindingImportResult } from '@/api/types'
import { codeSourcesApi } from '@/api/resources'
import { useFindingsStore } from '@/stores/findings'
import { useUiStore } from '@/stores/ui'

export function useGitSourceCheck(targetId: number) {
  const findings = useFindingsStore()
  const ui = useUiStore()

  const sources = ref<CodeSource[]>([])
  const loadingSources = ref<boolean>(false)
  const sourceId = ref<number | null>(null)
  const branch = ref<string>('')
  const preview = ref<FindingImportResult | null>(null)
  const error = ref<string | null>(null)
  const checking = ref<boolean>(false)
  const importing = ref<boolean>(false)

  async function loadSources(): Promise<void> {
    loadingSources.value = true

    try {
      sources.value = await codeSourcesApi.list()

      if (sourceId.value === null || !sources.value.some((row) => row.id === sourceId.value)) {
        sourceId.value = sources.value[0]?.id ?? null
      }
    } finally {
      loadingSources.value = false
    }
  }

  async function addSource(input: { name: string; url: string; username?: string; token?: string; private_key?: string }): Promise<void> {
    const row = await codeSourcesApi.add(input)

    sources.value = [...sources.value, row]
    sourceId.value = row.id
  }

  async function removeSource(id: number): Promise<void> {
    await codeSourcesApi.remove(id)
    sources.value = sources.value.filter((row) => row.id !== id)

    if (sourceId.value === id) {
      sourceId.value = sources.value[0]?.id ?? null
    }
  }

  async function inspect(): Promise<void> {
    preview.value = null
    error.value = null

    if (sourceId.value === null || !branch.value.trim()) {
      return
    }

    checking.value = true

    try {
      preview.value = await codeSourcesApi.check(sourceId.value, branch.value.trim(), targetId, true)
      void loadSources() // picks up a host key pinned by this very check, if it just was
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      checking.value = false
    }
  }

  /**
   * Save what the preview found; resolves to whether it succeeded.
   */
  async function run(): Promise<boolean> {
    if (sourceId.value === null || !branch.value.trim() || importing.value) {
      return false
    }

    importing.value = true

    try {
      const result = await codeSourcesApi.check(sourceId.value, branch.value.trim(), targetId, false)

      ui.notify(result.created ? `${result.created} new ${result.created === 1 ? 'finding' : 'findings'}` : result.notes[0] ?? 'Nothing new')

      if (result.created) {
        await findings.load()
      }

      void loadSources()

      return true
    } catch (failure) {
      ui.fail(failure)

      return false
    } finally {
      importing.value = false
    }
  }

  function reset(): void {
    branch.value = ''
    preview.value = null
    error.value = null
  }

  return { sources, loadingSources, sourceId, branch, preview, error, checking, importing, loadSources, addSource, removeSource, inspect, run, reset }
}

export type GitSourceCheckState = ReturnType<typeof useGitSourceCheck>
