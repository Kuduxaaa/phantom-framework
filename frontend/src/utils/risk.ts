/**
 * How bad things stand, from the open findings alone: the worst severity
 * sets the level, and how many of that severity there are moves it within
 * the level. A reading aid, not a score to report.
 */

import { t } from '@/i18n'
import type { Finding, Severity } from '@/types'
import { isOpenFinding, SEVERITY_ORDER } from './findingView'

export interface Risk {
  level:  Severity | null
  label:  string
  filled: number
  title:  string
}

export const RISK_STEPS = 10

const FLOOR: Record<Severity, number> = { CRITICAL: 8, HIGH: 5, MEDIUM: 3, LOW: 1, INFO: 0 }
const ROOM: Record<Severity, number> = { CRITICAL: 2, HIGH: 2, MEDIUM: 1, LOW: 1, INFO: 0 }

/**
 * Order of two sets of open findings, the worse first: more of the worst
 * severity, then more of the next one.
 */
export function compareRisk(a: Pick<Finding, 'severity'>[], b: Pick<Finding, 'severity'>[]): number {
  for (const severity of Object.keys(SEVERITY_ORDER) as Severity[]) {
    const difference = b.filter((finding) => finding.severity === severity).length - a.filter((finding) => finding.severity === severity).length

    if (difference) {
      return difference
    }
  }

  return 0
}

export function riskOf(findings: Pick<Finding, 'severity' | 'status'>[]): Risk {
  const open = findings.filter(isOpenFinding)
  const level = (Object.keys(SEVERITY_ORDER) as Severity[]).find((severity) => open.some((finding) => finding.severity === severity)) ?? null

  if (level === null) {
    return { level: null, label: t('scans.risk.none'), filled: 0, title: t('scans.risk.noneTitle') }
  }

  const worst = open.filter((finding) => finding.severity === level).length
  const name = t(`menus.enums.${level.toLowerCase() as Lowercase<Severity>}`)

  return {
    level,
    label:  name,
    filled: Math.min(RISK_STEPS, FLOOR[level] + Math.min(ROOM[level], Math.floor(Math.log2(worst)))),
    title:  t('scans.risk.title', { level: name.toLowerCase(), count: worst }),
  }
}
