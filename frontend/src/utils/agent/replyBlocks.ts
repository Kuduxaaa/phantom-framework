/**
 * Reply Markdown shaped for reading: agents often title a section with
 * a paragraph that is only bold text ("**flow #719 in short:**"). Such a
 * paragraph becomes a small heading, so every section title in a reply
 * shares one calm style whether the agent wrote `###` or bold. A
 * leading mark without letters (a warning sign) may stay in front.
 */

import type { Inline } from '@/utils/notes/inline'
import { isLinkKind } from '@/utils/notes/links'
import type { Block } from '@/utils/notes/markdown'

const SECTION_LEVEL = 3

const BARE = /^[^\p{L}\p{N}]*$/u

const MARK = /\[\[([a-z_]+)(?::(\d+))?\]\]/g

/**
 * A reply without reference marks nothing can open (`[[scope:1]]`, a tool
 * name in brackets): they read as plain words.
 */
export function readableMarks(text: string): string {
  return text.replace(MARK, (whole, kind: string, id?: string) => (id && isLinkKind(kind) ? whole : [kind.replaceAll('_', ' '), id].filter(Boolean).join(' ')))
}

/**
 * Whether a paragraph's inline nodes are bold text alone, apart from
 * marks without letters or digits.
 */
export function isBoldTitle(inline: Inline[]): boolean {
  const strong = inline.filter((node) => node.type === 'strong')
  const rest = inline.filter((node) => node.type !== 'strong')

  return strong.length === 1 && rest.every((node) => node.type === 'text' && BARE.test(node.text) && !node.text.includes('\n'))
}

/**
 * The blocks of a reply with bold-only paragraphs as section headings.
 */
export function replyBlocks(blocks: Block[]): Block[] {
  return blocks.map((block): Block => (block.type === 'paragraph' && isBoldTitle(block.inline)
    ? { type: 'heading', level: SECTION_LEVEL, inline: block.inline.flatMap((node) => (node.type === 'strong' ? node.children : [node])) }
    : block))
}
