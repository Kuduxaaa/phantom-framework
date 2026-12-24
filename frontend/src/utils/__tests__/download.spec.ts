import { describe, expect, it } from 'vitest'
import { downloadHref } from '../download'

describe('downloadHref', () => {
  it('states the choice and keeps other parameters', () => {
    expect(downloadHref('/api/v1/flows/2/body/response', false)).toBe('/api/v1/flows/2/body/response?reveal=false')
    expect(downloadHref('/api/v1/flows/2/body/response?decoded=true', true)).toBe('/api/v1/flows/2/body/response?decoded=true&reveal=true')
    expect(downloadHref('/x?reveal=true', false)).toBe('/x?reveal=false')
  })
})
