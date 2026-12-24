import { describe, expect, it } from 'vitest'
import { exportUrl } from '../assets/export'

describe('asset export URL', () => {
  it('carries the filters, the format and the reveal choice, not paging', () => {
    const url = exportUrl({ type: ['subdomain', 'ip'], review: ['accepted'], search: 'api', sort: 'value', cursor: 'x', limit: 5 }, 'csv', false)

    expect(url).toBe('/api/v1/assets/export?format=csv&reveal=false&type=subdomain&type=ip&review=accepted&search=api')
  })
})
