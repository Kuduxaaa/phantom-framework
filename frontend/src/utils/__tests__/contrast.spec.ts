import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { blend, contrastRatio, parseColor, readTokens, type Rgba } from '../contrast'

function sheet(name: string): Record<string, string> {
  return readTokens(readFileSync(fileURLToPath(new URL(`../../styles/${name}`, import.meta.url)), 'utf8'))
}

const THEMES = {
  dark:  { ...sheet('tokens-dark.css'), ...sheet('tokens-dark-code.css') },
  light: { ...sheet('tokens-light.css'), ...sheet('tokens-light-code.css') },
}

function colorIn(tokens: Record<string, string>, name: string): Rgba {
  const value = parseColor(tokens[name] ?? '')

  if (!value) {
    throw new Error(`Token ${name} is not a plain colour: ${tokens[name]}`)
  }

  return value
}

const SURFACES = ['--bg', '--bg-sunken', '--surface', '--surface-2', '--surface-3', '--floating']

const TEXT = [
  '--fg', '--fg-muted', '--fg-subtle', '--fg-faint',
  '--accent', '--ok', '--warn', '--err', '--note',
  '--sev-critical', '--sev-high', '--sev-medium', '--sev-low', '--sev-info',
  '--m-get', '--m-post', '--m-put', '--m-delete', '--m-patch', '--m-other',
  '--syn-key', '--syn-str', '--syn-num', '--syn-keyword',
]

const LIGHT_TEXT = [
  '--tag-gray', '--tag-red', '--tag-orange', '--tag-amber', '--tag-green',
  '--tag-teal', '--tag-blue', '--tag-violet', '--tag-pink', '--err-strong',
]

describe('contrast helpers', () => {
  it('matches known WCAG ratios', () => {
    expect(contrastRatio(parseColor('#ffffff')!, parseColor('#000000')!)).toBeCloseTo(21, 1)
    expect(contrastRatio(parseColor('#777')!, parseColor('#fff')!)).toBeCloseTo(4.48, 1)
  })

  it('blends translucent colours onto the background', () => {
    expect(blend(parseColor('rgba(255, 255, 255, 0.5)')!, parseColor('#000000')!)).toEqual({ r: 128, g: 128, b: 128, a: 1 })
  })
})

describe.each(Object.entries(THEMES))('%s tokens meet WCAG AA', (theme, tokens) => {
  const color = (name: string): Rgba => colorIn(tokens, name)
  const text = theme === 'light' ? [...TEXT, ...LIGHT_TEXT] : TEXT

  it.each(text.flatMap((name) => SURFACES.map((surface) => [name, surface] as const)))('%s on %s is at least 4.5:1', (name, surface) => {
    expect(contrastRatio(color(name), color(surface))).toBeGreaterThanOrEqual(4.5)
  })

  it.each(SURFACES)('the focus ring on %s is at least 3:1', (surface) => {
    expect(contrastRatio(color('--focus'), color(surface))).toBeGreaterThanOrEqual(3)
  })

  it.each(['--accent-solid', '--accent-solid-hover', '--danger-solid', '--danger-solid-hover'])('white text on %s is at least 4.5:1', (fill) => {
    expect(contrastRatio(parseColor('#ffffff')!, color(fill))).toBeGreaterThanOrEqual(4.5)
  })

  it.each(['--accent-solid', '--danger-solid'])('%s stands out from the ground at 3:1', (fill) => {
    expect(contrastRatio(color(fill), color('--bg'))).toBeGreaterThanOrEqual(3)
  })

  it('inverted text on primary buttons is at least 4.5:1', () => {
    expect(contrastRatio(color('--bg'), color('--fg'))).toBeGreaterThanOrEqual(4.5)
  })
})

describe('theme parity', () => {
  it('the light theme defines every dark colour token and nothing else', () => {
    expect(Object.keys(THEMES.light).sort()).toEqual(Object.keys(THEMES.dark).sort())
  })
})
