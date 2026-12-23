import { describe, expect, it } from 'vitest'
import { wordEnd } from '../textSelection'

describe('a double-clicked word', () => {
  it('leaves out the space after it', () => {
    expect(wordEnd('GET /a HTTP/1.1', 0, 4)).toBe(3)
    expect(wordEnd('GET /a HTTP/1.1', 4, 6)).toBe(6)
  })

  it('keeps a selection of spaces only', () => {
    expect(wordEnd('a   b', 1, 4)).toBe(4)
  })
})
