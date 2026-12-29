import { readdirSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

/**
 * The rules of docs/design/interface.md that a file can be checked for,
 * so the interface does not drift back one component at a time.
 */

const ROOT = fileURLToPath(new URL('../../', import.meta.url))

const FILES = readdirSync(ROOT, { recursive: true, encoding: 'utf8' })
  .map((path) => path.replace(/\\/g, '/'))
  .filter((path) => /\.(vue|css|ts)$/.test(path) && !path.includes('__tests__'))
  .map((path) => {
    const text = readFileSync(`${ROOT}${path}`, 'utf8')
    const style = path.endsWith('.css') ? text : path.endsWith('.ts') ? '' : [...text.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map((match) => match[1]).join('\n')

    return { path, text, style: style.replace(/\/\*[\s\S]*?\*\//g, '') }
  })

const COMPONENTS = FILES.filter(({ path }) => !path.startsWith('styles/tokens'))

/**
 * Where the accent may appear: the mark itself, and what waits for the
 * user.
 */
const ACCENT = [
  'components/access/PAccessSignIn.vue',
  'components/agent/PAgentConversationRow.vue',
  'components/agent/PAgentOpenWork.vue',
  'components/agent/agent-work.css',
  'components/atoms/PFormField.vue',
  'components/atoms/PToriiMark.vue',
  'components/autopilot/PAutopilotPage.vue',
  'components/molecules/PNotifications.vue',
  'components/proxy/PProxyHeader.vue',
  'components/proxy/PProxySidebar.vue',
  'components/proxy/intercept/PInterceptToolbar.vue',
  'components/reports/new-details.css',
  'components/settings/connections/PConnTokenResult.vue',
  'components/signatures/template-repositories.css',
  'styles/app.css',
]

function breaking(pattern: RegExp): string[] {
  return COMPONENTS.flatMap(({ path, style }) => [...style.matchAll(pattern)].map((match) => `${path}: ${match[0].trim()}`))
}

describe('the interface keeps to its rules', () => {
  it('takes every text size from the type scale', () => {
    expect(breaking(/font-size:\s*[\d.]+(px|rem)/g)).toEqual([])
  })

  it('takes every corner from the radius scale, but for marks of a few pixels', () => {
    expect(breaking(/border-radius:[^;]*?(?<![\d.])([4-9]|\d{2,})(\.\d+)?px[^;]*/g)).toEqual([])
  })

  it('has no blurred glass', () => {
    expect(breaking(/backdrop-filter:|filter:\s*blur/g)).toEqual([])
  })

  it('has no colours written into utility classes', () => {
    const found = COMPONENTS.flatMap(({ path, text }) => [...text.matchAll(/[a-z]+-\[[^\]\s]*(?:rgba?\(|#[0-9a-f]{3,8})[^\]\s]*\]/g)].map((match) => `${path}: ${match[0]}`))

    expect(found).toEqual([])
  })

  it('uses only tokens that exist', () => {
    const known = new Set(FILES.flatMap(({ text }) => [...text.matchAll(/(--[a-z][\w-]*)['"]?\s*:/g)].map((match) => match[1])))

    const unknown = COMPONENTS.flatMap(({ path, style }) => [...style.matchAll(/var\((--[a-z][\w-]*)\)/g)]
      .filter((match) => !known.has(match[1]!) && !match[1]!.startsWith('--reka-'))
      .map((match) => `${path}: ${match[1]}`))

    expect(unknown).toEqual([])
  })

  it('keeps the accent for the mark and for what needs the user', () => {
    const used = COMPONENTS.filter(({ style, text }) => /var\(--accent(-soft|-strong|-solid|-hover|-solid-hover)?\)/.test(style) || /fill="var\(--accent/.test(text)).map(({ path }) => path)

    expect(used.filter((path) => !ACCENT.includes(path))).toEqual([])
  })
})
