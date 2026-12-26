import { describe, expect, it } from 'vitest'
import { findSecrets, isSensitiveHeader, maskPieces, maskText, maskUrl, maskValue } from '../secrets'

describe('header masking', () => {
  it('shows the cross-origin policy, which is no secret', () => {
    const policy = 'Access-Control-Allow-Origin: https://evil.example\nAccess-Control-Allow-Credentials: true'

    expect(maskText(policy)).toBe(policy)
    expect(isSensitiveHeader('X-Credentials')).toBe(true)
  })

  it('keeps the auth scheme and hides the credential', () => {
    const out = maskText('Authorization: Bearer abc.def.ghi-token-value')

    expect(out.startsWith('Authorization: Bearer ••••••••')).toBe(true)
    expect(out).not.toContain('abc.def.ghi-token-value')
  })

  it('masks cookie values but keeps cookie names', () => {
    const out = maskText('Cookie: sid=s3cr3t; theme=dark')

    expect(out).toContain('sid=')
    expect(out).toContain('theme=')
    expect(out).not.toContain('s3cr3t')
    expect(out).not.toContain('=dark')
  })

  it('masks only the value of Set-Cookie, not its attributes', () => {
    const out = maskText('Set-Cookie: session=abcdef123456; Path=/; HttpOnly')

    expect(out).not.toContain('abcdef123456')
    expect(out).toContain('Path=/; HttpOnly')
  })

  it('leaves ordinary headers alone', () => {
    const line = 'Content-Type: application/json'

    expect(maskText(line)).toBe(line)
    expect(isSensitiveHeader('Content-Type')).toBe(false)
    expect(isSensitiveHeader('X-Api-Key')).toBe(true)
  })

  it('describes a masked header value with its scheme and length', () => {
    expect(maskValue('Bearer 12345')).toBe('Bearer •••••••• (Bearer, 5 chars)')
  })
})

describe('parameters and fields', () => {
  it('masks sensitive query parameters only', () => {
    const out = maskUrl('/login?user=alice&access_token=XYZ123&next=/home')

    expect(out).toContain('user=alice')
    expect(out).toContain('next=/home')
    expect(out).not.toContain('XYZ123')
  })

  it('masks sensitive form fields in bodies', () => {
    const out = maskText('username=alice&password=hunter2')

    expect(out).toContain('username=alice')
    expect(out).not.toContain('hunter2')
  })

  it('masks sensitive JSON string fields', () => {
    const out = maskText('{"email":"a@b.c","password":"p@ss","refresh_token":"r1"}')

    expect(out).toContain('"email":"a@b.c"')
    expect(out).not.toContain('p@ss')
    expect(out).not.toContain('"r1"')
  })
})

describe('known token formats', () => {
  it.each([
    ['JWT', 'token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c here'],
    ['AWS key', 'key AKIAIOSFODNN7EXAMPLE end'],
    ['GitHub token', 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789'],
    ['Stripe key', ['sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc'].join('_')],
  ])('finds a %s', (kind, text) => {
    const spans = findSecrets(text)

    expect(spans.length).toBe(1)
    expect(spans[0]!.kind).toBe(kind)
  })

  it('masks a private key block', () => {
    const out = maskText('-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----')

    expect(out).not.toContain('MIIEow')
  })
})

describe('presentation only', () => {
  it('never changes the input string', () => {
    const original = 'Authorization: Bearer keep-me'
    const copy = original.slice()

    maskText(original)

    expect(original).toBe(copy)
  })

  it('masks a secret split across highlighted pieces', () => {
    const pieces = [
      { text: 'Authorization', cls: 'tok-hname' },
      { text: ':', cls: 'tok-punct' },
      { text: ' Bearer sec', cls: 'tok-hval' },
      { text: 'ret-value', cls: 'tok-hval' },
    ]

    const { pieces: out, count } = maskPieces(pieces)
    const joined = out.map((piece) => piece.text).join('')

    expect(count).toBe(1)
    expect(joined).not.toContain('secret-value')
    expect(joined.startsWith('Authorization: Bearer ')).toBe(true)
    expect(out.some((piece) => piece.cls === 'tok-secret')).toBe(true)
  })

  it('returns the same pieces when there is nothing to mask', () => {
    const pieces = [{ text: 'GET / HTTP/1.1', cls: '' }]

    expect(maskPieces(pieces)).toEqual({ pieces, count: 0 })
  })
})
