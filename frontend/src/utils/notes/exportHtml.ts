/**
 * Turn a note's Markdown into a standalone, printable HTML document for
 * the HTML and PDF exports. The Markdown comes from the backend export,
 * so the export redaction policy has already been applied. Every text is
 * escaped and only http(s) and mailto links survive, exactly like the
 * reading view; nothing in a note can run as HTML.
 */

import type { Inline } from './inline'
import { safeHref } from './inline'
import { parseMarkdown, type Block } from './markdown'

const ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }

/**
 * Escape text for HTML.
 */
export function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (char) => ESCAPES[char]!)
}

function inline(nodes: Inline[]): string {
  return nodes.map((node) => {
    switch (node.type) {
      case 'text':
        return escapeHtml(node.text).replace(/\n/g, '<br>')
      case 'code':
        return `<code>${escapeHtml(node.text)}</code>`
      case 'strong':
        return `<strong>${inline(node.children)}</strong>`
      case 'em':
        return `<em>${inline(node.children)}</em>`
      case 'link':
        return safeHref(node.href)
          ? `<a href="${escapeHtml(node.href.trim())}" rel="noopener noreferrer nofollow">${inline(node.children)}</a>`
          : inline(node.children)
      case 'ref':
        return `<span class="ref">${escapeHtml(node.alias ?? `${node.kind} ${node.id}`)}</span>`
    }
  }).join('')
}

function block(node: Block): string {
  switch (node.type) {
    case 'heading':
      return `<h${node.level}>${inline(node.inline)}</h${node.level}>`
    case 'paragraph':
      return `<p>${inline(node.inline)}</p>`
    case 'list': {
      const tag = node.ordered ? 'ol' : 'ul'
      const items = node.items.map((item) => item.task === null
        ? `<li>${inline(item.inline)}</li>`
        : `<li class="task${item.task ? ' done' : ''}"><span class="box">${item.task ? '&#10003;' : ''}</span>${inline(item.inline)}</li>`)

      const start = node.ordered && node.start !== 1 ? ` start="${node.start}"` : ''

      return `<${tag}${start}>${items.join('')}</${tag}>`
    }
    case 'code':
      return `<pre><code>${escapeHtml(node.text)}</code></pre>`
    case 'quote':
      return `<blockquote>${node.blocks.map(block).join('')}</blockquote>`
    case 'rule':
      return '<hr>'
    case 'table': {
      const style = (column: number) => (node.align[column] ? ` style="text-align:${node.align[column]}"` : '')
      const head = node.head.map((cell, column) => `<th${style(column)}>${inline(cell)}</th>`).join('')
      const rows = node.rows.map((row) => `<tr>${row.map((cell, column) => `<td${style(column)}>${inline(cell)}</td>`).join('')}</tr>`).join('')

      return `<table><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table>`
    }
  }
}

const STYLE = `
  :root { color-scheme: light; }
  body { margin: 0; background: #fff; color: #1d1d1f; font: 15px/1.7 Geist, system-ui, sans-serif; }
  main { max-width: 720px; margin: 48px auto; padding: 0 32px; }
  h1, h2, h3, h4, h5, h6 { font-family: Geist, sans-serif; line-height: 1.25; letter-spacing: -0.01em; margin: 1.6em 0 0.5em; }
  h1.title { font-size: 2em; margin-top: 0; }
  .meta { color: #6e6e73; font-size: 13px; margin: -8px 0 32px; }
  table { border-collapse: collapse; width: 100%; margin: 1em 0; font-size: 14px; }
  th, td { border: 1px solid #e3e3e6; padding: 6px 10px; text-align: left; vertical-align: top; }
  th { background: #f6f6f8; }
  code { font: 0.88em "Geist Mono", ui-monospace, monospace; background: #f2f2f4; padding: 1px 5px; border-radius: 5px; }
  pre { background: #f6f6f8; padding: 14px 16px; border-radius: 10px; overflow-x: auto; }
  pre code { background: none; padding: 0; }
  blockquote { margin: 1em 0; padding-left: 16px; border-left: 2px solid #d2d2d7; color: #515154; }
  hr { border: 0; border-top: 1px solid #e5e5ea; margin: 2em 0; }
  a { color: #c33a23; }
  .ref { padding: 0 7px; border-radius: 6px; background: #f2f2f4; font-size: 0.92em; }
  li.task { list-style: none; margin-left: -1.3em; }
  li.task .box { display: inline-block; width: 13px; height: 13px; margin-right: 8px; border: 1.5px solid #8e8e93; border-radius: 3px; font-size: 10px; line-height: 12px; text-align: center; vertical-align: -1px; }
  li.task.done { color: #8e8e93; text-decoration: line-through; }
  @media print { main { margin: 0 auto; } a { color: inherit; } }
`

/**
 * A complete HTML document for one note.
 *
 * Args:
 *   title: Note title.
 *   markdown: The exported Markdown body (already redacted by policy).
 *   meta: A short line under the title (workspace, date).
 */
export function noteHtmlDocument(title: string, markdown: string, meta: string): string {
  const body = parseMarkdown(markdown).map(block).join('\n')

  return [
    '<!doctype html>',
    '<html lang="en"><head><meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    `<title>${escapeHtml(title)}</title>`,
    `<style>${STYLE}</style>`,
    '</head><body><main>',
    `<h1 class="title">${escapeHtml(title)}</h1>`,
    `<p class="meta">${escapeHtml(meta)}</p>`,
    body,
    '</main></body></html>',
  ].join('\n')
}

/**
 * Drop the YAML front matter the Markdown export starts with; the HTML
 * header shows the title instead.
 */
export function withoutFrontMatter(markdown: string): string {
  const match = /^---\n[\s\S]*?\n---\n+/.exec(markdown)

  return match ? markdown.slice(match[0].length) : markdown
}
