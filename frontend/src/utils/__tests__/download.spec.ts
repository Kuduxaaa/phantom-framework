import { describe, expect, it } from 'vitest'
import { canMaskBody, downloadHref } from '../download'

describe('downloadHref', () => {
  it('states the choice and keeps other parameters', () => {
    expect(downloadHref('/api/v1/flows/2/body/response', false)).toBe('/api/v1/flows/2/body/response?reveal=false')
    expect(downloadHref('/api/v1/flows/2/body/response?decoded=true', true)).toBe('/api/v1/flows/2/body/response?decoded=true&reveal=true')
    expect(downloadHref('/x?reveal=true', false)).toBe('/x?reveal=false')
  })
})


describe('canMaskBody', () => {
  it('accepts decoded bodies and bodies without an active content coding', () => {
    expect(canMaskBody({})).toBe(true)
    expect(canMaskBody({ content_encoding: 'identity, Identity ' })).toBe(true)
    expect(canMaskBody({ content_encoding: 'gzip, br', decoded: true })).toBe(true)
  })

  it('refuses missing bodies and bodies with codings still applied', () => {
    expect(canMaskBody(null)).toBe(false)
    expect(canMaskBody({ content_encoding: 'gzip', decoded: false })).toBe(false)
    expect(canMaskBody({ content_encoding: 'identity, unrecognized' })).toBe(false)
  })
})
