/**
 * Signature templates store.
 *
 * The library holds thousands of signatures, so it is read in parts: the
 * search and the filter run on the backend, `items` are the rows loaded
 * so far and `more` reads the next ones. `counts` are of the whole
 * library, `total` and `groups` of all that matches. Built-in templates
 * are read-only; user templates are editable. Validation is always done
 * by the backend parser and validator.
 */

import { defineStore } from 'pinia'
import { computed, ref, shallowRef } from 'vue'
import { toTemplate } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { signaturesApi } from '@/api/resources'
import type { Signature, SignatureBulkAction, SignatureDetail, SignatureGroup, SignatureKind, SignatureMatch, SignaturePage, SignatureTarget, ValidationReport } from '@/api/types'
import type { SignatureTemplate } from '@/types'

const PAGE = 100

/**
 * The most rows one request returns.
 */
const MAX_PAGE = 500

export const useTemplatesStore = defineStore('templates', () => {
  const items = shallowRef<SignatureTemplate[]>([])
  const total = ref<number>(0)
  const groups = shallowRef<SignatureGroup[]>([])
  const counts = ref<Record<SignatureKind, number>>({ all: 0, active: 0, custom: 0, imported: 0 })
  const query = ref<string>('')
  const kind = ref<SignatureKind>('all')

  const activeId = ref<string>('')
  const detail = ref<SignatureDetail | null>(null)
  const loading = ref(false)
  const loaded = ref(false)

  /**
   * The open signature: its row, or its detail when it is not among the
   * loaded rows.
   */
  const active = computed<SignatureTemplate | undefined>(() => {
    const row = items.value.find((item) => item.id === activeId.value)

    return row ?? (detail.value && String(detail.value.id) === activeId.value ? toTemplate(detail.value) : undefined)
  })

  const match = computed<SignatureMatch>(() => ({ search: query.value.trim() || undefined, kind: kind.value }))

  let latest = 0

  /**
   * Read rows from `offset`; an answer that a newer request overtook is
   * dropped.
   */
  async function read(offset: number, limit: number): Promise<SignaturePage | null> {
    const request = ++latest

    loading.value = true

    try {
      const page = await signaturesApi.page({ ...match.value, offset, limit })

      return request === latest ? page : null
    } finally {
      if (request === latest) {
        loading.value = false
      }
    }
  }

  function show(page: SignaturePage, before: SignatureTemplate[]): void {
    const known = new Set(before.map((item) => item.pk))

    items.value = [...before, ...page.items.map(toTemplate).filter((item) => !known.has(item.pk))]
    total.value = page.total
    groups.value = page.groups
    counts.value = page.counts
    loaded.value = true
  }

  /**
   * Read the library from its start under the current search and filter.
   */
  async function load(): Promise<void> {
    const page = await read(0, PAGE)

    if (page) {
      show(page, [])

      if (!activeId.value && items.value[0]) {
        await setActive(items.value[0].id)
      }
    }
  }

  /**
   * Read the next rows, unless all are here or a read is under way.
   */
  async function more(): Promise<void> {
    if (loading.value || items.value.length >= total.value) {
      return
    }

    const page = await read(items.value.length, PAGE)

    if (page) {
      show(page, items.value)
    }
  }

  /**
   * Read the loaded rows again after signatures changed, and the open one
   * when it is not among them; one that is gone gives way to the first.
   */
  async function refresh(): Promise<void> {
    const page = await read(0, Math.min(MAX_PAGE, Math.max(PAGE, items.value.length)))

    if (!page) {
      return
    }

    show(page, [])

    if (!items.value.some((item) => item.id === activeId.value)) {
      await reload().catch(() => setActive(items.value[0]?.id ?? ''))
    }
  }

  /**
   * Select a template and load its YAML.
   */
  async function setActive(id: string): Promise<void> {
    activeId.value = id

    if (!id) {
      detail.value = null
      return
    }

    const loadedDetail = await signaturesApi.get(Number(id))

    if (activeId.value === id) {
      detail.value = loadedDetail
    }
  }

  /**
   * Load the active template's detail again (after a restore).
   */
  async function reload(): Promise<void> {
    await setActive(activeId.value)
  }

  function validate(template: string): Promise<ValidationReport> {
    return signaturesApi.validate(template)
  }

  async function create(template: string): Promise<SignatureTemplate> {
    const created = await signaturesApi.create(template)

    activeId.value = String(created.id)
    detail.value = created
    await refresh()

    return toTemplate(created)
  }

  async function save(pk: number, template: string): Promise<SignatureTemplate> {
    const updated = await signaturesApi.update(pk, { template })

    replace(updated)

    if (detail.value?.id === pk) {
      detail.value = updated
    }

    return toTemplate(updated)
  }

  async function setEnabled(pk: number, enabled: boolean): Promise<void> {
    replace(await signaturesApi.update(pk, { is_active: enabled }))
  }

  async function remove(pk: number): Promise<void> {
    await signaturesApi.remove(pk)
    drop(pk)
  }

  /**
   * Turn many signatures on or off, or delete them; resolves to how many
   * changed.
   */
  async function bulk(target: SignatureTarget, action: SignatureBulkAction): Promise<number> {
    const { changed } = await signaturesApi.bulk(target, action)

    await refresh()

    return changed
  }

  /**
   * Show a changed signature in its row and, when it is open, there.
   */
  function replace(changed: Signature): void {
    items.value = items.value.map((item) => (item.pk === changed.id ? toTemplate(changed) : item))

    if (detail.value?.id === changed.id) {
      detail.value = { ...detail.value, is_active: changed.is_active }
    }
  }

  function drop(pk: number): void {
    items.value = items.value.filter((item) => item.pk !== pk)

    if (activeId.value === String(pk)) {
      activeId.value = items.value[0]?.id ?? ''
      detail.value = null
    }
  }

  let timer: ReturnType<typeof setTimeout> | undefined

  /**
   * Read again shortly after the last of a run of events.
   */
  function changed(): void {
    if (loaded.value) {
      clearTimeout(timer)
      timer = setTimeout(() => void refresh().catch(() => undefined), 250)
    }
  }

  realtime.on('signature.created', changed)
  realtime.on('signature.updated', (m) => { replace(m.data as Signature); changed() })
  realtime.on('signature.deleted', (m) => { drop((m.data as { id: number }).id); changed() })
  realtime.on('signatures.changed', changed)

  return { items, total, groups, counts, query, kind, match, activeId, active, detail, loading, loaded, load, more, refresh, setActive, reload, validate, create, save, setEnabled, remove, bulk }
})
