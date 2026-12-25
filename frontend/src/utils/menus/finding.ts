/**
 * The menu of a finding, for its row in the Findings table and on a
 * target's page: open in the inspector, change its status or severity
 * (the current one checked), re-test with a new scan, copy its link or
 * URL, attach it, and delete (asked in the row).
 */

import { i18n, type MessageKey, t } from '@/i18n'
import type { Finding, FindingStatus, Severity } from '@/types'
import { grouped, type MenuItem } from './types'

export const FINDING_STATUSES: FindingStatus[] = [
  'SUSPECTED', 'NEW', 'TRIAGING', 'VALIDATED', 'REPORTED', 'ACCEPTED', 'RESOLVED', 'REOPENED', 'DUPLICATE', 'FALSE_POSITIVE', 'WONT_FIX',
]

export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

export type FindingAction =
  | 'open' | 'status' | 'severity' | 'retest' | 'rescan' | 'link' | 'url' | 'attach' | 'delete'
  | `status:${FindingStatus}` | `severity:${Severity}`

/**
 * "FALSE_POSITIVE" as "False positive", in the interface language for
 * the finding statuses and severities; any other value sentence-cased.
 */
export function enumLabel(value: string): string {
  const key = `menus.enums.${value.toLowerCase()}`

  if (i18n.global.te(key, 'en')) {
    return t(key as MessageKey)
  }

  const words = value.toLowerCase().replace(/_/g, ' ')

  return words.charAt(0).toUpperCase() + words.slice(1)
}

export function findingMenu(finding: Finding): MenuItem<FindingAction>[] {
  return grouped<FindingAction>(
    [{ id: 'open', label: t('menus.common.open'), icon: 'finding', shortcut: '↵' }],
    [
      {
        id:       'status',
        label:    t('menus.finding.status'),
        icon:     'check',
        children: FINDING_STATUSES.map((status) => ({ id: `status:${status}` as const, label: enumLabel(status), checked: finding.status === status })),
      },
      {
        id:       'severity',
        label:    t('menus.finding.severity'),
        icon:     'shield',
        children: SEVERITIES.map((severity) => ({ id: `severity:${severity}` as const, label: enumLabel(severity), checked: finding.severity === severity })),
      },
      { id: 'retest', label: t('menus.finding.retest'), icon: 'refresh' },
      { id: 'rescan', label: t('menus.finding.rescan'), icon: 'scan', handoff: true },
    ],
    [
      { id: 'link', label: t('menus.common.copyLink'), icon: 'note' },
      Boolean(finding.affected_url) && { id: 'url', label: t('menus.finding.url'), icon: 'copy' },
      { id: 'attach', label: t('menus.common.attach'), icon: 'agent' },
    ],
    [{ id: 'delete', label: t('menus.common.delete'), icon: 'trash', danger: true, shortcut: 'Del', handoff: true }],
  )
}

export type DuplicateAction = 'open' | 'keep' | 'merge'

/**
 * The menu of one finding in a duplicate group.
 */
export function duplicateMenu(kept: boolean): MenuItem<DuplicateAction>[] {
  return grouped<DuplicateAction>(
    [{ id: 'open', label: t('menus.common.open'), icon: 'finding', shortcut: '↵' }],
    [
      !kept && { id: 'keep', label: t('menus.duplicate.keep'), icon: 'check' },
      !kept && { id: 'merge', label: t('menus.duplicate.merge'), icon: 'layers' },
    ],
  )
}

export type LinkedRequestAction = 'open' | 'preview' | 'caption' | 'copy' | 'unlink'

/**
 * The menu of one request linked to a finding.
 */
export function linkedRequestMenu(): MenuItem<LinkedRequestAction>[] {
  return grouped<LinkedRequestAction>(
    [
      { id: 'open', label: t('menus.common.open'), icon: 'proxy', shortcut: '↵' },
      { id: 'preview', label: t('menus.linkedRequest.preview'), icon: 'search' },
      { id: 'caption', label: t('menus.linkedRequest.caption'), icon: 'note' },
      { id: 'copy', label: t('menus.linkedRequest.copy'), icon: 'copy' },
    ],
    [{ id: 'unlink', label: t('menus.linkedRequest.unlink'), icon: 'close', danger: true }],
  )
}
