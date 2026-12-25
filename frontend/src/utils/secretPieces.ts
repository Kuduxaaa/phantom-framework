/**
 * Mask secrets inside text that is already split into highlighted
 * pieces, for the message viewers and the comparer.
 */

import { findSecrets, placeholder, type SecretFinder } from './secrets'

export interface TextPiece {
  text: string
  cls:  string
}

/**
 * Mask secrets inside already-highlighted pieces of text. Spans are found
 * on the joined text, so a secret split across pieces is still caught;
 * each masked stretch becomes one `tok-secret` piece with its placeholder.
 * `find` replaces how they are found.
 */
export function maskPieces<T extends TextPiece>(pieces: T[], find: SecretFinder = findSecrets): { pieces: TextPiece[]; count: number } {
  const text = pieces.map((piece) => piece.text).join('')
  const spans = find(text)

  if (!spans.length) {
    return { pieces, count: 0 }
  }

  const out: TextPiece[] = []

  let position = 0
  let spanIndex = 0

  for (const piece of pieces) {
    const pieceStart = position
    const pieceEnd = position + piece.text.length

    let cursor = pieceStart

    while (cursor < pieceEnd) {
      const span = spans[spanIndex]

      if (!span || span.start >= pieceEnd) {
        out.push({ text: piece.text.slice(cursor - pieceStart), cls: piece.cls })
        cursor = pieceEnd

        continue
      }

      if (cursor < span.start) {
        out.push({ text: piece.text.slice(cursor - pieceStart, span.start - pieceStart), cls: piece.cls })
        cursor = span.start

        continue
      }

      if (cursor === span.start) {
        out.push({ text: placeholder(text.slice(span.start, span.end), span.kind), cls: 'tok-secret' })
      }

      cursor = Math.min(span.end, pieceEnd)

      if (span.end <= pieceEnd) {
        spanIndex += 1
      }
    }

    position = pieceEnd
  }

  return { pieces: out, count: spans.length }
}
