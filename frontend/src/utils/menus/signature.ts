/**
 * The menu of a signature in the catalogue (open, duplicate into an
 * editable copy, enable or disable, copy its id, delete a custom one in
 * the row), and the YAML of a copy.
 */

import type { SignatureBulkAction } from '@/api/types'
import { t } from '@/i18n'
import type { SignatureTemplate } from '@/types'
import { grouped, type MenuItem } from './types'

export type SignatureAction = 'open' | 'duplicate' | 'enable' | 'disable' | 'copy' | 'delete'

export function signatureMenu(template: SignatureTemplate): MenuItem<SignatureAction>[] {
  return grouped<SignatureAction>(
    [
      { id: 'open',      label: t('menus.common.open'), icon: 'signature', shortcut: '↵' },
      { id: 'duplicate', label: t('menus.signature.duplicate'), icon: 'copy' },
      template.is_active ? { id: 'disable', label: t('menus.signature.disable'), icon: 'pause' } : { id: 'enable', label: t('menus.signature.enable'), icon: 'play' },
    ],
    [
      { id: 'copy', label: t('menus.signature.copy'), icon: 'copy' },
    ],
    [
      template.source === 'user' && { id: 'delete', label: t('menus.common.delete'), icon: 'trash', danger: true, shortcut: 'Del', handoff: true },
    ],
  )
}

/**
 * The menu of all the signatures a group lists.
 */
export function signatureGroupMenu(items: SignatureTemplate[]): MenuItem<SignatureBulkAction>[] {
  return grouped<SignatureBulkAction>(
    [
      items.some((item) => !item.is_active) && { id: 'on', label: t('menus.signature.allOn'), icon: 'play' },
      items.some((item) => item.is_active) && { id: 'off', label: t('menus.signature.allOff'), icon: 'pause' },
    ],
    [
      items.length > 0 && items.every((item) => item.source === 'user') && { id: 'delete', label: t('menus.signature.allDelete'), icon: 'trash', danger: true, handoff: true },
    ],
  )
}

/**
 * The YAML of an editable copy: only the top-level `id` and `name`
 * lines are rewritten; the backend parses and validates the result.
 */
export function signatureCopy(yaml: string, signatureId: string, name: string): string {
  return yaml
    .replace(/^id:.*$/m, `id: ${signatureId}-copy`)
    .replace(/^name:.*$/m, `name: ${JSON.stringify(`${name} (copy)`)}`)
}

export type SignatureRevisionAction = 'view' | 'copy' | 'restore'

/**
 * The menu of one earlier version of a signature.
 */
export function signatureRevisionMenu(isUser: boolean): MenuItem<SignatureRevisionAction>[] {
  return grouped<SignatureRevisionAction>(
    [
      { id: 'view', label: t('menus.revision.view'), icon: 'eye', shortcut: '↵' },
      { id: 'copy', label: t('menus.file.copyHash'), icon: 'shield' },
    ],
    [isUser && { id: 'restore', label: t('menus.revision.restore'), icon: 'refresh' }],
  )
}
