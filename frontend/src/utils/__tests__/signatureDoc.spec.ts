import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { analyseSignature, isMap, text, texts, toScalar } from '../signatureDoc'
import { summarizeSignature } from '../signatureSummary'
import { emitYaml } from '../yamlEmit'
import { Plain, parseYamlDoc } from '../yamlLite'

const TEMPLATES = join(__dirname, '../../../../backend/templates')

function walk(dir: string): string[] {
  return readdirSync(dir).filter((name) => name !== 'community').flatMap((name) => {
    const path = join(dir, name)

    return statSync(path).isDirectory() ? walk(path) : name.endsWith('.yaml') ? [path] : []
  })
}

const files = walk(TEMPLATES)

describe('builder round trip over every shipped template', () => {
  it('finds the templates', () => {
    expect(files.length).toBeGreaterThanOrEqual(26)
  })

  it.each(files.map((file) => [file.slice(TEMPLATES.length + 1), file] as const))('%s', (_name, file) => {
    const source = readFileSync(file, 'utf-8')
    const analysis = analyseSignature(source)

    expect(analysis.lock).toBeNull()

    const written = emitYaml(analysis.doc)

    expect(parseYamlDoc(written)).toEqual(analysis.doc)
    expect(summarizeSignature(written)).toEqual(summarizeSignature(source))
    expect(emitYaml(parseYamlDoc(written))).toBe(written)
  })
})

describe('builder edits', () => {
  const SOURCE = [
    'id: demo',
    'name: Demo',
    'version: 1.0',
    'severity: low',
    'description: >',
    '  A demo signature.',
    '',
    'tags:',
    '  - demo',
    '',
    'info:',
    '  owner: team',
    '',
    'requests:',
    '  - method: GET',
    '    path:',
    '      - "/?q={{payload}}"',
    '    body: "keep me"',
    '    matchers:',
    '      - type: word',
    '        words:',
    '          - "error"',
    '      - type: dsl',
    '        dsl:',
    '          - "len(body) > 10"',
    '',
  ].join('\n')

  it('keeps unknown keys and unsupported matchers when writing back', () => {
    const analysis = analyseSignature(SOURCE)

    expect(analysis.kept).toEqual(['info', 'body', 'dsl matcher'])

    const doc = analysis.doc!
    const request = (doc.requests as never[])[0] as Record<string, never>

    ;(request.path as unknown as string[]).push('/?id={{payload}}')

    const written = emitYaml(doc)
    const again = parseYamlDoc(written)

    expect(isMap(again) && again.info).toEqual({ owner: new Plain('team') })
    expect(written).toContain('version: 1.0')
    expect(written).toContain('body: "keep me"')
    expect(written).toContain('len(body) > 10')
    expect(texts(((again as Record<string, never>).requests as never[])[0]!['path'])).toEqual(['/?q={{payload}}', '/?id={{payload}}'])
  })

  it('counts comments and locks unsupported syntax', () => {
    expect(analyseSignature(`# note\n${SOURCE.replace('severity: low', 'severity: low  # why')}`).comments).toBe(2)
    expect(analyseSignature(`${SOURCE}\nextra: &anchor value\n`).lock).toContain('anchors')
    expect(analyseSignature('id: x\n').lock).toContain('requests')
  })

  it('keeps strings quoted and plain scalars as written', () => {
    const doc = { a: 'true', b: '1.0', c: new Plain('1.0'), d: '{{BaseURL}}/x', e: 'line one\nline two', f: toScalar('sqli'), g: toScalar("' OR 1=1--") }
    const written = emitYaml(doc)

    expect(parseYamlDoc(written)).toEqual(doc)
    expect(written).toContain('c: 1.0')
    expect(written).toContain('f: sqli')
    expect(written).toContain('g: "\' OR 1=1--"')
    expect(text(new Plain('x'))).toBe('x')
  })
})
