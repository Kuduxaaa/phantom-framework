import type { MarkdownRenderer } from 'vitepress'

import { classifyTask, commitPattern, splitNote } from '../roadmap/parse'

import type { TaskStatus } from '../roadmap/types'

type StateCore = Parameters<Parameters<MarkdownRenderer['core']['ruler']['push']>[1]>[0]
type Token     = StateCore['tokens'][number]

const milestonePage = /^roadmap\/m\d+-(?!status\.md$)[^/]+\.md$/
const taskPrefix    = /^\[( |x|X)\]\s+/

const statusLabel: Record<TaskStatus, string> = {
  done     : 'Done',
  progress : 'In progress',
  planned  : 'Planned',
}

/**
 * Roadmap rendering without touching the Markdown files.
 *
 * On milestone pages (roadmap/m0…m9) every `- [x]` / `- [ ]` item becomes
 * a styled task: a check mark, ring or accent ring by status, the task
 * text, an "In progress" chip, and the delivery note after the em dash in
 * a quieter run. On every roadmap page, seven-character commit hashes in
 * backticks link to the commit on GitHub.
 *
 * @param md         Markdown renderer from `markdown.config`.
 * @param repository Repository URL, for example `https://github.com/owner/name`.
 */
export function roadmapTasks(md: MarkdownRenderer, repository: string): void {
  md.core.ruler.push('kuro_roadmap', (state) => {
    const page = String(state.env?.relativePath ?? '').replace(/^en\//, '')

    if (!page.startsWith('roadmap/')) {
      return
    }

    const tokens = state.tokens

    tokens.forEach((token, index) => {
      if (token.type !== 'inline' || !token.children) {
        return
      }

      const item = tokens[index - 2]

      if (milestonePage.test(page) && item?.type === 'list_item_open' && tokens[index - 1]?.type === 'paragraph_open') {
        decorateTask(state, tokens, index - 2, token)
      }

      token.children = linkCommits(state, token.children, repository)
    })
  })
}

/**
 * Create a raw HTML inline token.
 *
 * @param state   Core state.
 * @param content HTML to emit.
 */
function html(state: StateCore, content: string): Token {
  const token = new state.Token('html_inline', '', 0)

  token.content = content

  return token
}

/**
 * Turn one task list item into the styled task markup.
 *
 * @param state     Core state.
 * @param tokens    Block tokens of the page.
 * @param itemIndex Index of the item's `list_item_open`.
 * @param inline    The item's inline token.
 */
function decorateTask(state: StateCore, tokens: Token[], itemIndex: number, inline: Token): void {
  const children = inline.children ?? []
  const first    = children[0]
  const prefix   = first?.type === 'text' ? taskPrefix.exec(first.content) : null

  if (!first || !prefix) {
    return
  }

  const checked  = prefix[1].toLowerCase() === 'x'
  const body     = inline.content.replace(taskPrefix, '')
  const { note } = splitNote(body)
  const status   = classifyTask(checked, note, body)
  const item     = tokens[itemIndex]

  item.attrJoin('class', `kuro-task is-${status}`)
  markList(tokens, itemIndex)

  first.content = first.content.slice(prefix[0].length)

  const before: Token[] = []
  const after: Token[]  = []

  let split = false

  children.forEach((child) => {
    if (split) {
      after.push(child)

      return
    }

    const at = child.type === 'text' ? child.content.indexOf(' — ') : -1

    if (at < 0) {
      before.push(child)

      return
    }

    const head = new state.Token('text', '', 0)
    const tail = new state.Token('text', '', 0)

    head.content = child.content.slice(0, at)
    tail.content = child.content.slice(at + 3)

    before.push(head)
    after.push(tail)
    split = true
  })

  const chip = status === 'progress'
    ? [html(state, '<span class="kuro-task__chip">In progress</span>')]
    : []

  const noteRun = after.length > 0
    ? [html(state, '<span class="kuro-task__note">'), ...after, html(state, '</span>')]
    : []

  inline.children = [
    html(state, `<span class="kuro-task__check" role="img" aria-label="${statusLabel[status]}"></span>`),
    html(state, '<span class="kuro-task__body"><span class="kuro-task__text">'),
    ...before,
    html(state, '</span>'),
    ...chip,
    ...noteRun,
    html(state, '</span>'),
  ]
}

/**
 * Mark the list that holds a task item, so the list loses its bullets.
 *
 * @param tokens    Block tokens of the page.
 * @param itemIndex Index of a `list_item_open` inside the list.
 */
function markList(tokens: Token[], itemIndex: number): void {
  const level = tokens[itemIndex].level - 1

  for (let index = itemIndex - 1; index >= 0; index -= 1) {
    const token = tokens[index]

    if (token.type === 'bullet_list_open' && token.level === level) {
      if (!token.attrGet('class')?.includes('kuro-tasks')) {
        token.attrJoin('class', 'kuro-tasks')
      }

      return
    }
  }
}

/**
 * Replace commit hashes in inline code with links to the commit.
 *
 * @param state      Core state.
 * @param children   Inline tokens.
 * @param repository Repository URL.
 */
function linkCommits(state: StateCore, children: Token[], repository: string): Token[] {
  let insideLink = 0

  return children.map((child) => {
    if (child.type === 'link_open') {
      insideLink += 1
    }

    if (child.type === 'link_close') {
      insideLink -= 1
    }

    if (insideLink > 0 || child.type !== 'code_inline' || !commitPattern.test(child.content)) {
      return child
    }

    const hash = child.content

    return html(
      state,
      `<a class="kuro-commit" href="${repository}/commit/${hash}" target="_blank" rel="noreferrer" title="Commit ${hash} on GitHub"><code>${hash}</code></a>`,
    )
  })
}
