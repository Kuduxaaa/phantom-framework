/**
 * The `@name` being typed before the caret, so the composer can offer the
 * user's agents. Null when the caret is not in one. An `@` that follows a
 * word (an e-mail address) starts nothing.
 */

export interface MentionQuery {
  start: number
  query: string
}

export function mentionQueryAt(text: string, caret: number): MentionQuery | null {
  const before = text.slice(0, caret)
  const at = before.lastIndexOf('@')

  if (at < 0) {
    return null
  }

  const prev = at > 0 ? before[at - 1]! : ''

  if (prev && !/[\s([]/.test(prev)) {
    return null
  }

  const typed = before.slice(at + 1)

  if (/[\n]/.test(typed) || typed.length > 40) {
    return null
  }

  return { start: at, query: typed }
}
