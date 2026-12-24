/**
 * Turn a parsed signature template into a readable summary for the
 * Overview tab: what it sends (method, paths, headers, body, attack and
 * payloads) and what it looks for (matchers and extractors).
 */

import { parseYaml, type YamlValue } from './yamlLite'

export interface MatcherSummary {
  type:      string
  part:      string | null
  condition: string | null
  negative:  boolean
  values:    string[]
}

export interface ExtractorSummary {
  type:   string
  name:   string | null
  part:   string
  group:  number | null
  values: string[]
}

export interface PayloadSummary {
  name:  string
  count: number
  first: string[]
}

export interface RequestSummary {
  method:            string
  paths:             string[]
  headers:           [string, string][]
  body:              string | null
  raw:               boolean
  attack:            string | null
  payloads:          PayloadSummary[]
  redirects:         boolean
  matchersCondition: string
  matchers:          MatcherSummary[]
  extractors:        ExtractorSummary[]
}

export interface SignatureSummary {
  description:      string | null
  tags:             string[]
  references:       string[]
  requests:         RequestSummary[]
  stopAtFirstMatch: boolean
}

type Map = { [key: string]: YamlValue }

const VALUE_KEYS = ['words', 'regex', 'status', 'dsl', 'size', 'binary', 'kval', 'json', 'xpath', 'script', 'tags'] as const

const PART_LESS = new Set(['dsl', 'status', 'size'])

function isMap(value: YamlValue | undefined): value is Map {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function text(value: YamlValue | undefined): string | null {
  return value === null || value === undefined || typeof value === 'object' ? null : String(value)
}

function strings(value: YamlValue | undefined): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => text(item) ?? '').filter(Boolean)
  }

  const single = text(value)

  return single ? [single] : []
}

function values(entry: Map): { type: string; values: string[] } {
  const declared = text(entry.type)
  const key = VALUE_KEYS.find((name) => entry[name] !== undefined)

  return { type: declared ?? key ?? 'unknown', values: key ? strings(entry[key]) : [] }
}

function matcher(entry: YamlValue): MatcherSummary | null {
  if (!isMap(entry)) {
    return null
  }

  const found = values(entry)

  return {
    ...found,
    part:      text(entry.part) ?? (PART_LESS.has(found.type) ? null : 'body'),
    condition: text(entry.condition),
    negative:  entry.negative === true,
  }
}

function extractor(entry: YamlValue): ExtractorSummary | null {
  if (!isMap(entry)) {
    return null
  }

  const group = entry.group

  return {
    ...values(entry),
    name:  text(entry.name),
    part:  text(entry.part) ?? 'body',
    group: typeof group === 'number' ? group : null,
  }
}

function payloads(value: YamlValue | undefined): PayloadSummary[] {
  if (!isMap(value)) {
    return []
  }

  return Object.entries(value).map(([name, list]) => {
    const items = strings(list)

    return { name, count: Array.isArray(list) ? list.length : items.length, first: items.slice(0, 3) }
  })
}

function request(entry: YamlValue): RequestSummary | null {
  if (!isMap(entry)) {
    return null
  }

  const raw = strings(entry.raw)
  const headers = isMap(entry.headers) ? Object.entries(entry.headers).map(([name, value]): [string, string] => [name, text(value) ?? '']) : []

  return {
    method:            (text(entry.method) ?? (raw.length ? raw[0]!.split(' ')[0]! : 'GET')).toUpperCase(),
    paths:             raw.length ? raw.map((item) => item.split('\n')[0] ?? item) : strings(entry.path),
    headers,
    body:              text(entry.body),
    raw:               raw.length > 0,
    attack:            text(entry.attack),
    payloads:          payloads(entry.payloads),
    redirects:         entry.redirects === true,
    matchersCondition: text(entry['matchers-condition']) ?? 'or',
    matchers:          Array.isArray(entry.matchers) ? entry.matchers.map(matcher).filter((item): item is MatcherSummary => item !== null) : [],
    extractors:        Array.isArray(entry.extractors) ? entry.extractors.map(extractor).filter((item): item is ExtractorSummary => item !== null) : [],
  }
}

/**
 * Summary of a signature's YAML source; null when it cannot be read.
 */
export function summarizeSignature(source: string): SignatureSummary | null {
  let document: YamlValue

  try {
    document = parseYaml(source)
  } catch {
    return null
  }

  if (!isMap(document)) {
    return null
  }

  const requests = document.requests ?? document.http

  return {
    description:      text(document.description),
    tags:             strings(document.tags),
    references:       strings(document.references ?? document.reference),
    requests:         Array.isArray(requests) ? requests.map(request).filter((item): item is RequestSummary => item !== null) : [],
    stopAtFirstMatch: document['stop-at-first-match'] === true,
  }
}
