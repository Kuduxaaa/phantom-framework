/**
 * Helpers of the workspace scope card: the details of an entry as a form
 * draft and back, and a short line saying when an entry applies.
 */

import type { ScopeEligibility, ScopeEntry, ScopeEntryInput, ScopeKind } from '@/api/types'
import { t } from '@/i18n'

/**
 * The details of an entry as the form edits them (empty strings for
 * unset; an empty kind means read it from the value).
 */
export interface EntryDetails {
  kind:        ScopeKind | ''
  eligibility: ScopeEligibility
  starts_on:   string
  ends_on:     string
  note:        string
}

/**
 * Empty details: kind read from the value, eligibility unknown.
 */
export function blankDetails(): EntryDetails {
  return { kind: '', eligibility: 'unknown', starts_on: '', ends_on: '', note: '' }
}

/**
 * The details of an entry, for editing.
 */
export function detailsOf(entry: ScopeEntry): EntryDetails {
  return { kind: entry.kind, eligibility: entry.eligibility, starts_on: entry.starts_on ?? '', ends_on: entry.ends_on ?? '', note: entry.note ?? '' }
}

/**
 * An entry to send from a value, a side and its details.
 */
export function entryInput(value: string, effect: 'include' | 'exclude', details: EntryDetails): ScopeEntryInput {
  return {
    value:       value.trim(),
    effect,
    kind:        details.kind || null,
    eligibility: details.eligibility,
    note:        details.note.trim() || null,
    starts_on:   details.starts_on || null,
    ends_on:     details.ends_on || null,
  }
}

/**
 * When an entry applies, in words; empty when always.
 */
export function datesText(entry: Pick<ScopeEntry, 'starts_on' | 'ends_on'>): string {
  if (entry.starts_on && entry.ends_on) {
    return t('workspace.scope.between', { from: entry.starts_on, to: entry.ends_on })
  }

  if (entry.starts_on) {
    return t('workspace.scope.from', { from: entry.starts_on })
  }

  return entry.ends_on ? t('workspace.scope.until', { to: entry.ends_on }) : ''
}
