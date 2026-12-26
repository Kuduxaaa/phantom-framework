import { describe, expect, it } from 'vitest'
import { summarizeSignature } from '../signatureSummary'
import { parseYaml } from '../yamlLite'

const SOURCE = `id: fuzz-param-sqli
name: SQL Injection - Parameter Fuzzing
version: 1.0
severity: medium
description: >
  Fuzzes common parameter names with SQL injection payloads
  and checks for database errors.

tags:
  - sqli
  - injection

references:
  - https://owasp.org/sqli

requests:
  - method: GET
    path:
      - "/?id={{payload}}"
      - "/?q={{payload}}"

    redirects: false
    headers:
      User-Agent: "Mozilla/5.0"

    attack: batteringram
    payloads:
      payload:
        - "'"
        - '"'
        - "\`"

    matchers-condition: or
    matchers:
      - type: dsl
        dsl:
          - "duration > 5"

      - type: regex
        part: body
        regex:
          - "SQL syntax.*?MySQL"
          - "Warning.*?\\\\Wpg_"
        condition: or

    extractors:
      - type: regex
        name: error_detail
        regex:
          - "(Fatal error[^<]{10,100})"
        group: 1

stop-at-first-match: true
`

describe('parseYaml', () => {
  it('reads maps, lists, lists of maps, folded blocks and quoted scalars', () => {
    const doc = parseYaml(SOURCE) as Record<string, unknown>

    expect(doc.id).toBe('fuzz-param-sqli')
    expect(doc.version).toBe(1)
    expect(doc.description).toBe('Fuzzes common parameter names with SQL injection payloads and checks for database errors.')
    expect(doc.tags).toEqual(['sqli', 'injection'])
    expect(doc['stop-at-first-match']).toBe(true)
  })

  it('keeps literal blocks, comments and flow lists', () => {
    const doc = parseYaml('body: |\n  a=1\n    b=2\nlist: [a, "b c"] # note\n# full comment\nurl: http://x.test/#frag\n') as Record<string, unknown>

    expect(doc.body).toBe('a=1\n  b=2')
    expect(doc.list).toEqual(['a', 'b c'])
    expect(doc.url).toBe('http://x.test/#frag')
  })
})

describe('summarizeSignature', () => {
  it('summarises what is sent and what is matched', () => {
    const summary = summarizeSignature(SOURCE)!
    const request = summary.requests[0]!

    expect(summary.tags).toEqual(['sqli', 'injection'])
    expect(summary.references).toEqual(['https://owasp.org/sqli'])
    expect(summary.stopAtFirstMatch).toBe(true)
    expect(request.method).toBe('GET')
    expect(request.paths).toEqual(['/?id={{payload}}', '/?q={{payload}}'])
    expect(request.headers).toEqual([['User-Agent', 'Mozilla/5.0']])
    expect(request.attack).toBe('batteringram')
    expect(request.payloads).toEqual([{ name: 'payload', count: 3, first: ["'", '"', '`'] }])
    expect(request.matchers.map((m) => [m.type, m.part, m.values.length])).toEqual([['dsl', null, 1], ['regex', 'body', 2]])
    expect(request.matchers[1]!.values[1]).toBe('Warning.*?\\Wpg_')
    expect(request.extractors[0]).toMatchObject({ type: 'regex', name: 'error_detail', group: 1 })
  })

  it('returns null for something that is not a template', () => {
    expect(summarizeSignature('- just\n- a list\n')).toBeNull()
    expect(summarizeSignature('')).toBeNull()
  })
})

describe('built-in templates', () => {
  it('every shipped signature summarises with requests and matchers', async () => {
    const { readdirSync, readFileSync, statSync } = await import('node:fs')
    const { join, resolve } = await import('node:path')
    const root = resolve(__dirname, '../../../../backend/templates')
    const files: string[] = []

    const walk = (dir: string): void => {
      for (const name of readdirSync(dir).filter((item) => item !== 'community')) {
        const path = join(dir, name)

        if (statSync(path).isDirectory()) {
          walk(path)
        } else if (name.endsWith('.yaml')) {
          files.push(path)
        }
      }
    }

    walk(root)

    expect(files.length).toBeGreaterThan(0)

    for (const file of files) {
      const summary = summarizeSignature(readFileSync(file, 'utf-8'))

      expect(summary, file).not.toBeNull()
      expect(summary!.requests.length, file).toBeGreaterThan(0)
      expect(summary!.requests.some((request) => request.matchers.length > 0) && summary!.requests.every((request) => request.matchers.every((m) => m.values.length > 0)), file).toBe(true)
      expect(summary!.description, file).toBeTruthy()
    }
  })
})
