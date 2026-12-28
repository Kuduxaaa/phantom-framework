/**
 * State of importing an OpenAPI or Swagger description into a new
 * collection: the chosen file, a name and optional description and
 * base URL, its dry-run preview, and the import itself, which creates
 * the collection with one request definition per operation.
 */

import { ref } from 'vue'
import type { OpenApiImportResult, RequestCollection } from '@/api/collectionTypes'
import { collectionsApi } from '@/api/resources'
import { useUiStore } from '@/stores/ui'

export function useOpenApiImport() {
  const ui = useUiStore()

  const file = ref<File | null>(null)
  const name = ref<string>('')
  const description = ref<string>('')
  const baseUrl = ref<string>('')
  const preview = ref<OpenApiImportResult | null>(null)
  const error = ref<string | null>(null)
  const checking = ref<boolean>(false)
  const importing = ref<boolean>(false)

  async function inspect(): Promise<void> {
    preview.value = null
    error.value = null

    if (!file.value || !name.value.trim()) {
      return
    }

    checking.value = true

    try {
      preview.value = await collectionsApi.importOpenApi(file.value, name.value.trim(), true, description.value.trim() || undefined, baseUrl.value.trim() || undefined)
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : String(failure)
    } finally {
      checking.value = false
    }
  }

  function choose(selected: File | null): void {
    file.value = selected
    preview.value = null
    error.value = null

    if (selected && !name.value.trim()) {
      name.value = selected.name.replace(/\.(json|ya?ml)$/i, '')
    }

    if (selected) {
      void inspect()
    }
  }

  /**
   * Create the collection from the last preview.
   *
   * Returns:
   * The new collection, or null if it failed.
   */
  async function run(): Promise<RequestCollection | null> {
    if (!file.value || !name.value.trim() || importing.value) {
      return null
    }

    importing.value = true

    try {
      const result = await collectionsApi.importOpenApi(file.value, name.value.trim(), false, description.value.trim() || undefined, baseUrl.value.trim() || undefined)

      if (!result.collection) {
        return null
      }

      ui.notify(`Imported ${result.operations} ${result.operations === 1 ? 'request' : 'requests'} into ${result.collection.name}`)

      return result.collection
    } catch (failure) {
      ui.fail(failure)

      return null
    } finally {
      importing.value = false
    }
  }

  function reset(): void {
    file.value = null
    name.value = ''
    description.value = ''
    baseUrl.value = ''
    preview.value = null
    error.value = null
  }

  return { file, name, description, baseUrl, preview, error, checking, importing, choose, inspect, run, reset }
}

export type OpenApiImportState = ReturnType<typeof useOpenApiImport>
