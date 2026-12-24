import { describe, expect, it } from 'vitest'
import { base32Decode, base32Encode, base64Decode, base64Encode } from '../decoder/base'
import { fromHex, hexDump, isReadable, looseText, strictText, toHex, utf8 } from '../decoder/bytes'
import { htmlDecode, htmlEncode, qpDecode, qpEncode, unicodeDecode, unicodeEncode, urlDecode, urlEncode } from '../decoder/text'

const text = (bytes: Uint8Array): string => looseText(bytes)

describe('base64', () => {
  it('round-trips text, unicode, binary and empty input', () => {
    for (const value of ['', 'f', 'fo', 'foo', 'hello world', 'こんにちは ✓']) {
      expect(text(base64Decode(base64Encode(utf8(value))))).toBe(value)
      expect(text(base64Decode(base64Encode(utf8(value), true)))).toBe(value)
    }

    const binary = new Uint8Array([0, 255, 254, 1, 128])

    expect(Array.from(base64Decode(base64Encode(binary)))).toEqual(Array.from(binary))
  })

  it('accepts the URL-safe alphabet, whitespace and missing padding', () => {
    expect(text(base64Decode('aGVsbG8gd29ybGQ'))).toBe('hello world')
    expect(text(base64Decode('aGVs\nbG8='))).toBe('hello')
    expect(Array.from(base64Decode('-_8'))).toEqual([251, 255])
    expect(base64Encode(new Uint8Array([251, 255]), true)).toBe('-_8')
  })

  it('refuses invalid input', () => {
    expect(() => base64Decode('ab$c')).toThrow(/unexpected/)
    expect(() => base64Decode('abcde')).toThrow(/length/)
  })
})

describe('base32', () => {
  it('matches RFC 4648 vectors and round-trips', () => {
    expect(base32Encode(utf8('foobar'))).toBe('MZXW6YTBOI======')
    expect(base32Encode(utf8('f'))).toBe('MY======')
    expect(text(base32Decode('mzxw6ytboi'))).toBe('foobar')
    expect(base32Encode(new Uint8Array())).toBe('')
    expect(() => base32Decode('MZ1')).toThrow(/Base32/)
  })
})

describe('hex', () => {
  it('reads common hex spellings', () => {
    expect(Array.from(fromHex('de ad:be-ef'))).toEqual([0xde, 0xad, 0xbe, 0xef])
    expect(Array.from(fromHex('\\x41\\x42'))).toEqual([0x41, 0x42])
    expect(toHex(new Uint8Array([0, 15, 255]))).toBe('000fff')
    expect(() => fromHex('abc')).toThrow(/even/)
    expect(() => fromHex('zz')).toThrow(/Not hex/)
  })

  it('dumps binary with offsets and ASCII', () => {
    expect(hexDump(utf8('AB'))).toBe(`00000000  ${'41 42'.padEnd(47)}  AB`)
  })
})

describe('url', () => {
  it('decodes to bytes, keeps stray percent signs, maps plus to space', () => {
    expect(text(urlDecode(utf8('a%20b+c%')))).toBe('a b c%')
    expect(text(urlDecode(utf8('%E3%81%82')))).toBe('あ')
    expect(Array.from(urlDecode(utf8('%FF')))).toEqual([255])
    expect(text(urlDecode(utf8('a+b'), false))).toBe('a+b')
  })

  it('encodes components and full URLs', () => {
    expect(urlEncode(utf8('a b&c/あ'))).toBe('a%20b%26c%2F%E3%81%82')
    expect(urlEncode(utf8('https://x.test/a b?q=1'), false)).toBe('https://x.test/a%20b?q=1')
  })
})

describe('html entities', () => {
  it('decodes named and numeric entities and leaves unknown ones', () => {
    expect(htmlDecode('&lt;a href=&quot;x&quot;&gt; &#39;&#x41;&amp;&unknown;')).toBe('<a href="x"> \'A&&unknown;')
    expect(htmlEncode(`<a b="c">'&`)).toBe('&lt;a b=&quot;c&quot;&gt;&#39;&amp;')
  })
})

describe('unicode escapes', () => {
  it('decodes \\u, \\u{} and \\x and escapes non-ASCII', () => {
    expect(unicodeDecode('\\u0041\\x42\\u{1F600}\\ud83d\\ude00')).toBe('AB😀😀')
    expect(unicodeEncode('aあ')).toBe('a\\u3042')
    expect(unicodeDecode(unicodeEncode('あいう😀'))).toBe('あいう😀')
  })
})

describe('quoted-printable', () => {
  it('round-trips and removes soft line breaks', () => {
    const value = 'Grüße = ' + 'x'.repeat(100)

    expect(text(qpDecode(utf8(qpEncode(utf8(value)))))).toBe(value)
    expect(text(qpDecode(utf8('a=3Db=\r\nc')))).toBe('a=bc')
  })
})

describe('text detection', () => {
  it('tells readable text from binary', () => {
    expect(isReadable(utf8('hello\nworld'))).toBe(true)
    expect(isReadable(new Uint8Array([0, 1, 2, 3]))).toBe(false)
    expect(strictText(new Uint8Array([0xff]))).toBeNull()
  })
})
