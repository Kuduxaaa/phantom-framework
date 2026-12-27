/**
 * State of importing a Postman collection into a new collection: the
 * chosen file, a name and optional description, its dry-run preview,
 * and the import itself, which creates the collection with one request
 * definition per request item.
 */

import { ref } from 'vue'
import type { PostmanImportResult, RequestCollection } from '@/api/collectionTypes'
import { collectionsApi } from '@/api/resources'
import { useUiStore } from '@/stores/ui'

export function usePostmanImport() {
  const ui = useUiStore()

  const file = ref<File | null>(null)
  const name = ref<string>('')
  const description = ref<string>('')
  const preview = ref<PostmanImportResult | null>(null)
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
      preview.value = await collectionsApi.importPostman(file.value, name.value.trim(), true, description.value.trim() || undefined)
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
      name.value = selected.name.replace(/\.postman_collection\.json$|\.json$/i, '')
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
      const result = await collectionsApi.importPostman(file.value, name.value.trim(), false, description.value.trim() || undefined)

      if (!result.collection) {
        return null
      }

      ui.notify(`Imported ${result.requests} ${result.requests === 1 ? 'request' : 'requests'} into ${result.collection.name}`)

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
    preview.value = null
    error.value = null
  }

  return { file, name, description, preview, error, checking, importing, choose, inspect, run, reset }
}

export type PostmanImportState = ReturnType<typeof usePostmanImport>
