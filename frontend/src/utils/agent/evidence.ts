/**
 * Checking the `[[kind:id]]` references an agent's or a model's reply
 * cites against the stored objects (`docs/agents/ai-evaluation.md`).
 *
 * Replies are checked once they are complete: requests made in the same
 * moment are sent together (one backend call), and each
 * message's result is kept, so scrolling a thread does not ask again.
 * `summary` turns the result into what the reply's evidence line says.
 */

import { referencesApi } from '@/api/resources'
import type { NoteLink } from '@/api/notesTypes'

interface Pending {
  key:     string
  text:    string
  resolve: (links: NoteLink[]) => void
  reject:  (error: unknown) => void
}

const REFERENCE = /\[\[[a-z_]+:\d+(?:\|[^\]\n]*)?\]\]/

const results = new Map<string, NoteLink[]>()
let waiting: Pending[] = []

export interface EvidenceSummary {
  found:   number
  missing: number
  cited:   boolean
}

/**
 * Whether a text cites any reference at all.
 */
export function cites(text: string): boolean {
  return REFERENCE.test(text)
}

async function flush(): Promise<void> {
  const batch = waiting

  waiting = []

  try {
    const { results: found } = await referencesApi.resolve(batch.map((item) => item.text))

    batch.forEach((item, index) => {
      const links = found[index] ?? []

      results.set(item.key, links)
      item.resolve(links)
    })
  } catch (error) {
    batch.forEach((item) => item.reject(error))
  }
}

/**
 * The references of one complete reply.
 */
export function checkEvidence(messageId: number, text: string): Promise<NoteLink[]> {
  const key = `${messageId}:${text.length}`
  const known = results.get(key)

  if (known) {
    return Promise.resolve(known)
  }

  return new Promise((resolve, reject) => {
    waiting.push({ key, text, resolve, reject })

    if (waiting.length === 1) {
      window.setTimeout(() => void flush(), 30)
    }
  })
}

/**
 * What a reply's evidence line says.
 */
export function summary(links: NoteLink[]): EvidenceSummary {
  const found = links.filter((link) => link.exists).length

  return { found, missing: links.length - found, cited: links.length > 0 }
}
