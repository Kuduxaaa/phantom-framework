/**
 * Signature templates store.
 *
 * Built-in templates come from the backend's template directory and are
 * read-only; user templates are editable. Validation is always done by the
 * backend parser and validator.
 */

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { toTemplate } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { signaturesApi } from '@/api/resources'
import type { Signature, SignatureBulkAction, SignatureDetail, ValidationReport } from '@/api/types'
import type { SignatureTemplate } from '@/types'

export const useTemplatesStore = defineStore('templates', () => {
  const items = ref<SignatureTemplate[]>([])
  const activeId = ref<string>('')
  const detail = ref<SignatureDetail | null>(null)
  const loading = ref(false)
  const loaded = ref(false)

  const active = computed<SignatureTemplate | undefined>(() => items.value.find((t) => t.id === activeId.value))
  const yaml = computed<string>(() => detail.value?.template ?? '')

  const grouped = computed<Record<string, SignatureTemplate[]>>(() => {
    const acc: Record<string, SignatureTemplate[]> = {}

    for (const template of items.value) {
      ;(acc[template.category] ??= []).push(template)
    }

    return acc
  })

  async function load(): Promise<void> {
    loading.value = true

    try {
      items.value = (await signaturesApi.list()).map(toTemplate)
      loaded.value = true

      if (!activeId.value && items.value[0]) {
        await setActive(items.value[0].id)
      }
    } finally {
      loading.value = false
    }
  }

  /**
   * Select a template and load its YAML.
   */
  async function setActive(id: string): Promise<void> {
    activeId.value = id

    const template = items.value.find((item) => item.id === id)

    if (!template) {
      detail.value = null
      return
    }

    const loadedDetail = await signaturesApi.get(template.pk)

    if (activeId.value === id) {
      detail.value = loadedDetail
    }
  }

  /**
   * Load the active template's detail again (after a restore).
   */
  async function reload(): Promise<void> {
    if (activeId.value !== null) {
      await setActive(activeId.value)
    }
  }

  function validate(template: string): Promise<ValidationReport> {
    return signaturesApi.validate(template)
  }

  async function create(template: string): Promise<SignatureTemplate> {
    const created = await signaturesApi.create(template)
    const summary = toTemplate(created)

    upsert(summary)
    activeId.value = summary.id
    detail.value = created

    return summary
  }

  async function save(pk: number, template: string): Promise<SignatureTemplate> {
    const updated = await signaturesApi.update(pk, { template })
    const mapped = toTemplate(updated)

    upsert(mapped)

    if (detail.value?.id === pk) {
      detail.value = updated
    }

    return mapped
  }

  async function setEnabled(pk: number, enabled: boolean): Promise<void> {
    const updated = await signaturesApi.update(pk, { is_active: enabled })

    upsert(toTemplate(updated))
  }

  async function remove(pk: number): Promise<void> {
    await signaturesApi.remove(pk)
    drop(pk)
  }

  /**
   * Turn many signatures on or off, or delete them; resolves to how many
   * changed.
   */
  async function bulk(pks: number[], action: SignatureBulkAction): Promise<number> {
    const { changed } = await signaturesApi.bulk(pks, action)

    await refresh()

    return changed
  }

  /**
   * Read the list again after many signatures changed, keeping the open
   * one when it is still there.
   */
  async function refresh(): Promise<void> {
    items.value = (await signaturesApi.list()).map(toTemplate)

    if (!items.value.some((item) => item.id === activeId.value)) {
      await setActive(items.value[0]?.id ?? '')
    }
  }

  function upsert(template: SignatureTemplate): void {
    const index = items.value.findIndex((item) => item.pk === template.pk)

    if (index === -1) {
      items.value.push(template)
    } else {
      items.value[index] = template
    }
  }

  function drop(pk: number): void {
    items.value = items.value.filter((item) => item.pk !== pk)

    if (active.value === undefined) {
      activeId.value = items.value[0]?.id ?? ''
      detail.value = null
    }
  }

  realtime.on('signature.created', (m) => upsert(toTemplate(m.data as Signature)))
  realtime.on('signature.updated', (m) => upsert(toTemplate(m.data as Signature)))
  realtime.on('signature.deleted', (m) => drop((m.data as { id: number }).id))

  realtime.on('signatures.changed', () => void refresh().catch(() => undefined))

  return { bulk, refresh, items, activeId, active, detail, yaml, grouped, loading, loaded, load, setActive, reload, validate, create, save, setEnabled, remove }
})
