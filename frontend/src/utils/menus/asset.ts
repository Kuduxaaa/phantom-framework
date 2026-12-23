/**
 * The menu of an asset row (and the inspector's ⋯): open it, review it
 * (accept, ignore, or back to discovered), add a host as a target or open
 * the target it already is, show its host's traffic in
 * History, copy its value, delete it (confirmed in the row). Review
 * applies to every selected asset when the row is part of a selection.
 */

import type { AssetSummary, AssetType } from '@/api/assetTypes'
import { t } from '@/i18n'
import { grouped, type MenuItem } from './types'

export type AssetAction = 'open' | 'accept' | 'ignore' | 'reset' | 'target' | 'history' | 'copy' | 'delete'

const HOSTS: AssetType[] = ['domain', 'subdomain', 'ip']

export function assetMenu(asset: AssetSummary, targeted: boolean = false): MenuItem<AssetAction>[] {
  return grouped<AssetAction>(
    [{ id: 'open', label: t('menus.asset.open'), icon: 'eye', shortcut: '↵' }],
    [
      { id: 'accept', label: t('menus.asset.accept'), icon: 'check', disabled: asset.review === 'accepted' },
      { id: 'ignore', label: t('menus.asset.ignore'), icon: 'close', disabled: asset.review === 'ignored' },
      { id: 'reset', label: t('menus.asset.reset'), disabled: asset.review === 'discovered' },
    ],
    [
      HOSTS.includes(asset.type) ? { id: 'target', label: t(targeted ? 'menus.asset.openTarget' : 'menus.asset.addTarget'), icon: 'target' } : null,
      asset.host ? { id: 'history', label: t('menus.asset.history'), icon: 'layers' } : null,
      { id: 'copy', label: t('menus.asset.copy'), icon: 'copy' },
    ],
    [{ id: 'delete', label: t('menus.asset.delete'), icon: 'trash', danger: true, shortcut: 'Del', handoff: true }],
  )
}
