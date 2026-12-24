/**
 * State of the import panel: the source (pasted text or a file), parsing
 * options, a debounced preview from the backend, and the import itself.
 *
 * Nothing is saved until `run`; the preview parses on the backend with
 * the same code the import uses, so what it shows is what will be stored.
 */

import { computed, ref, watch, type Ref } from 'vue'
import { payloadsApi } from '@/api/resources'
import type { PayloadFormat, PayloadImportPreview, PayloadImportRequest, PayloadSeparator } from '@/api/payloadTypes'
import { usePayloadsStore } from '@/stores/payloads'
import { useUiStore } from '@/stores/ui'
import { csvColumnValue, decodeDelimiter, fileToBase64 } from '@/utils/payloads'

const PREVIEW_DELAY = 300

/**
 * Import state for one collection.
 */
export function usePayloadImport(collectionId: Ref<number>) {
  const store = usePayloadsStore()
  const ui = useUiStore()

  const source = ref<'paste' | 'file'>('paste')
  const text = ref<string>('')
  const file = ref<File | null>(null)
  const fileData = ref<string | null>(null)
  const format = ref<PayloadFormat>('txt')
  const separator = ref<PayloadSeparator>('newline')
  const delimiter = ref<string>('')
  const csvHeader = ref<boolean>(false)
  const csvColumn = ref<string>('')
  const encoding = ref<string>('auto')
  const trim = ref<boolean>(false)
  const dropEmpty = ref<boolean>(false)
  const dedupe = ref<boolean>(false)
  const mode = ref<'append' | 'replace'>('append')

  const preview = ref<PayloadImportPreview | null>(null)
  const previewError = ref<string | null>(null)
  const previewing = ref<boolean>(false)
  const importing = ref<boolean>(false)

  const delimiterError = computed<string | null>(() => {
    if (separator.value !== 'custom') {
      return null
    }

    const decoded = decodeDelimiter(delimiter.value)

    return 'error' in decoded ? decoded.error : null
  })

  const request = computed<PayloadImportRequest | null>(() => {
    const hasContent = source.value === 'paste' ? text.value.length > 0 : fileData.value !== null

    if (!hasContent || delimiterError.value) {
      return null
    }

    return {
      content:        source.value === 'paste' ? text.value : null,
      content_base64: source.value === 'file' ? fileData.value : null,
      format:         format.value,
      separator:      separator.value,
      delimiter:      separator.value === 'custom' ? delimiter.value : null,
      encoding:       source.value === 'file' ? encoding.value : 'auto',
      csv_column:     format.value === 'csv' ? csvColumnValue(csvColumn.value, csvHeader.value) : null,
      csv_header:     csvHeader.value,
      trim:           trim.value,
      drop_empty:     dropEmpty.value,
      dedupe:         dedupe.value,
      origin:         source.value === 'file' ? 'file' : 'clipboard',
      filename:       source.value === 'file' ? file.value?.name ?? null : null,
    }
  })

  async function choose(selected: File | null): Promise<void> {
    file.value = selected
    fileData.value = selected ? await fileToBase64(selected) : null

    const extension = selected?.name.split('.').pop()?.toLowerCase()

    if (extension === 'csv' || extension === 'json') {
      format.value = extension
      separator.value = extension === 'csv' ? 'comma' : separator.value
    }
  }

  let timer: ReturnType<typeof setTimeout> | null = null

  watch([request, collectionId], () => {
    if (timer) {
      clearTimeout(timer)
    }

    if (!request.value) {
      preview.value = null
      previewError.value = null

      return
    }

    timer = setTimeout(refresh, PREVIEW_DELAY)
  }, { deep: true })

  async function refresh(): Promise<void> {
    const body = request.value

    if (!body) {
      return
    }

    previewing.value = true

    try {
      preview.value = await payloadsApi.preview({ ...body, collection_id: collectionId.value, preview_items: 50 })
      previewError.value = null
    } catch (error) {
      preview.value = null
      previewError.value = error instanceof Error ? error.message : String(error)
    } finally {
      previewing.value = false
    }
  }

  async function run(): Promise<boolean> {
    if (!request.value || importing.value) {
      return false
    }

    importing.value = true

    try {
      const result = await payloadsApi.importItems(collectionId.value, { ...request.value, mode: mode.value })
      const skipped = result.skipped_duplicates + result.skipped_empty

      ui.notify(`Imported ${result.imported.toLocaleString()} ${result.imported === 1 ? 'payload' : 'payloads'}${skipped ? `, skipped ${skipped.toLocaleString()}` : ''}`)
      store.upsert(result.collection)
      await store.reloadItems()

      text.value = ''
      await choose(null)

      return true
    } catch (error) {
      ui.fail(error)

      return false
    } finally {
      importing.value = false
    }
  }

  return {
    source, text, file, format, separator, delimiter, csvHeader, csvColumn, encoding, trim, dropEmpty, dedupe, mode,
    preview, previewError, previewing, importing, delimiterError, request,
    choose, run,
  }
}

export type PayloadImportState = ReturnType<typeof usePayloadImport>
