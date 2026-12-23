/**
 * Reading an access-check matrix for display: how the rows are grouped
 * by what they mean, and, for one cell, whether an account reached data
 * it should not have. The order puts the states that need attention
 * first, so the few rows that matter sit at the top
 * (`docs/guides/access-check.md`).
 */

import type { AccessAccount, AccessCell, AccessCheck, AccessRow, RowState } from '@/api/accessTypes'

export const STATE_ORDER: RowState[] = ['exposed', 'open', 'generic', 'unclear', 'protected', 'public', 'expected']

export const STATE_LABEL: Record<RowState, string> = {
  waiting:   'Waiting',
  exposed:   'Another account read the owner\'s data',
  open:      'Served without signing in',
  generic:   'Same answer for other accounts',
  unclear:   'Could not compare',
  protected: 'Only the owner',
  public:    'Public',
  expected:  'Allowed',
}

export const VERDICT_LABEL: Record<AccessCell['verdict'], string> = {
  waiting:   '…',
  owner:     'Owner',
  same:      'Same data',
  different: 'Different',
  refused:   'Refused',
  failed:    'Failed',
}

export interface MatrixGroup {
  state: RowState
  label: string
  rows:  AccessRow[]
}

/**
 * The rows of a check grouped by state, in the order a tester reads them.
 */
export function groupRows(rows: AccessRow[]): MatrixGroup[] {
  const seen = new Map<RowState, AccessRow[]>()

  for (const row of rows) {
    const list = seen.get(row.state) ?? []

    list.push(row)
    seen.set(row.state, list)
  }

  return STATE_ORDER.filter((state) => seen.has(state)).map((state) => ({
    state,
    label: STATE_LABEL[state],
    rows:  seen.get(state) ?? [],
  }))
}

export function cellOf(row: AccessRow, key: string): AccessCell {
  return row.cells[key] ?? ({ verdict: 'waiting' } as AccessCell)
}

/**
 * Whether an account (not the owner, not signed out, not trusted) got the
 * owner's data. When nobody was recognised as the owner and one account
 * got it, that account may be the owner, so it does not count.
 */
export function leaked(check: AccessCheck, row: AccessRow, account: AccessAccount): boolean {
  const trusted = check.options.trusted.includes(account.key)

  return cellOf(row, account.key).verdict === 'same' && account.key !== row.owner && account.key !== 'signed_out' && !trusted && row.note !== 'owner_unknown'
}

/**
 * Whether the signed-out client got this request's data.
 */
export function servedSignedOut(row: AccessRow): boolean {
  return cellOf(row, 'signed_out').verdict === 'same'
}

export function alarming(row: AccessRow): boolean {
  return row.state === 'exposed' || row.state === 'open'
}
