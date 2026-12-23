/**
 * The menus of the payload library, built once: a collection's menu
 * (its sidebar row's right-click menu and the ⋯ menu of the open
 * collection) and the menu of payloads in the open collection. The
 * export formats are listed here for the Export button too.
 */

import { t, tn } from '@/i18n'
import type { PayloadCollection, PayloadFormat, PayloadSeparator } from '@/api/payloadTypes'
import { grouped, type MenuItem } from './types'

export interface PayloadExport {
  key:        string
  label:      string
  format:     PayloadFormat
  separator?: PayloadSeparator
}

export const PAYLOAD_EXPORTS: PayloadExport[] = [
  { key: 'lines', get label() { return t('menus.payloads.exportLines') }, format: 'txt',  separator: 'newline' },
  { key: 'comma', get label() { return t('menus.payloads.exportComma') }, format: 'txt',  separator: 'comma' },
  { key: 'tab',   get label() { return t('menus.payloads.exportTab') },   format: 'txt',  separator: 'tab' },
  { key: 'json',  get label() { return t('menus.payloads.exportJson') },  format: 'json' },
  { key: 'csv',   get label() { return t('menus.payloads.exportCsv') },   format: 'csv',  separator: 'comma' },
]

export type CollectionAction =
  | 'open' | 'rename' | 'duplicate' | 'dup:same' | 'dup:vault' | 'dup:global' | 'export' | `export:${string}`
  | 'link' | 'attach' | 'archive' | 'restore' | 'delete'

/**
 * The actions of a collection. `row` adds open and rename, which the
 * open collection's own header already offers.
 */
export function collectionMenu(collection: PayloadCollection, row: boolean): MenuItem<CollectionAction>[] {
  const duplicate: MenuItem<CollectionAction>[] = [
    { id: 'dup:same', label: t('menus.payloads.dupSame') },
    collection.scope === 'global' ? { id: 'dup:vault', label: t('menus.payloads.dupVault') } : { id: 'dup:global', label: t('menus.payloads.dupGlobal') },
  ]

  return grouped<CollectionAction>(
    [
      row && { id: 'open', label: t('menus.common.open'), icon: 'payload', shortcut: '↵' },
      row && !collection.read_only && { id: 'rename', label: t('menus.common.rename'), icon: 'decoder', shortcut: 'F2', handoff: true },
      { id: 'duplicate', label: collection.read_only ? t('menus.payloads.makeCopy') : t('menus.common.duplicate'), icon: 'copy', children: duplicate },
      { id: 'export', label: t('menus.common.export'), icon: 'download', disabled: !collection.item_count, children: PAYLOAD_EXPORTS.map((item) => ({ id: `export:${item.key}` as const, label: item.label })) },
    ],
    [
      { id: 'link', label: t('menus.common.copyLink'), icon: 'note' },
      { id: 'attach', label: t('menus.common.attach'), icon: 'agent' },
    ],
    [
      collection.archived ? { id: 'restore', label: t('menus.common.restore'), icon: 'archive' } : { id: 'archive', label: collection.read_only ? t('menus.payloads.hide') : t('menus.common.archive'), icon: 'archive' },
      !collection.read_only && { id: 'delete', label: t('menus.payloads.deleteColl'), icon: 'trash', danger: true, shortcut: row ? 'Del' : undefined, handoff: true },
    ],
  )
}

/**
 * The export a menu id asks for.
 */
export function exportOf(action: string): PayloadExport | undefined {
  return action.startsWith('export:') ? PAYLOAD_EXPORTS.find((item) => `export:${item.key}` === action) : undefined
}

export type PayloadItemAction = 'edit' | 'copy' | 'all' | 'trim' | 'drop_empty' | 'dedupe' | 'delete'

/**
 * The actions on payloads of the open collection: the right-clicked one
 * (edit, copy) and the selection (`count` items). An archived
 * collection is read-only, so only copy and select remain.
 */
export function payloadItemMenu(count: number, readonly: boolean): MenuItem<PayloadItemAction>[] {
  const several = count > 1

  return grouped<PayloadItemAction>(
    [
      !readonly && { id: 'edit', label: t('menus.payloads.edit'), icon: 'decoder', shortcut: 'Dbl', handoff: true },
      { id: 'copy', label: several ? tn('menus.payloads.copyValues', count) : t('menus.payloads.copyValue'), icon: 'copy' },
      { id: 'all', label: t('menus.payloads.selectAll'), icon: 'check', shortcut: 'Ctrl A' },
    ],
    readonly ? [] : [
      { id: 'trim', label: t('menus.payloads.trim'), icon: 'decoder' },
      { id: 'drop_empty', label: t('menus.payloads.dropEmpty'), icon: 'filter' },
      { id: 'dedupe', label: t('menus.payloads.dedupe'), icon: 'layers' },
    ],
    readonly ? [] : [
      { id: 'delete', label: several ? tn('menus.payloads.deleteMany', count) : t('menus.payloads.delete'), icon: 'trash', danger: true, shortcut: 'Del' },
    ],
  )
}
