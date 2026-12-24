import { describe, expect, it } from 'vitest'
import { readableMarks } from '@/utils/agent/replyBlocks'

describe('reference marks in a reply', () => {
  it('keeps what can be opened and spells out the rest', () => {
    expect(readableMarks('See [[flow:12]] and [[finding:3]]')).toBe('See [[flow:12]] and [[finding:3]]')
    expect(readableMarks('In [[scope:1]], from [[session_profile_list]]')).toBe('In scope 1, from session profile list')
    expect(readableMarks('A matrix [[1,2]] stays')).toBe('A matrix [[1,2]] stays')
  })
})
