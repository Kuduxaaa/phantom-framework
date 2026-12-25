/**
 * Processing steps and payload sources: menu choices, short labels and
 * defaults for the Intruder editor.
 */

import type { PayloadSet, PayloadSource, ProcessingStep } from '@/api/intruderTypes'

export const STEP_CHOICES: { label: string; step: ProcessingStep }[] = [
  { label: 'Prefix',          step: { op: 'prefix', value: '' } },
  { label: 'Suffix',          step: { op: 'suffix', value: '' } },
  { label: 'Replace',         step: { op: 'replace', find: 'x', replace: '', regex: false } },
  { label: 'URL-encode',      step: { op: 'url_encode', all: false } },
  { label: 'URL-encode all',  step: { op: 'url_encode', all: true } },
  { label: 'URL-decode',      step: { op: 'url_decode' } },
  { label: 'Base64-encode',   step: { op: 'base64_encode' } },
  { label: 'Base64-decode',   step: { op: 'base64_decode' } },
  { label: 'Hex-encode',      step: { op: 'hex_encode' } },
  { label: 'Hex-decode',      step: { op: 'hex_decode' } },
  { label: 'Upper case',      step: { op: 'case', mode: 'upper' } },
  { label: 'Lower case',      step: { op: 'case', mode: 'lower' } },
  { label: 'MD5',             step: { op: 'hash', algorithm: 'md5' } },
  { label: 'SHA-1',           step: { op: 'hash', algorithm: 'sha1' } },
  { label: 'SHA-256',         step: { op: 'hash', algorithm: 'sha256' } },
  { label: 'SHA-512',         step: { op: 'hash', algorithm: 'sha512' } },
]

/**
 * Short chip label of a step; value-carrying steps show their inputs
 * next to the label.
 */
export function stepLabel(step: ProcessingStep): string {
  switch (step.op) {
    case 'prefix':
      return 'Prefix'
    case 'suffix':
      return 'Suffix'
    case 'replace':
      return step.regex ? 'Replace regex' : 'Replace'
    case 'url_encode':
      return step.all ? 'URL-encode all' : 'URL-encode'
    case 'case':
      return step.mode === 'upper' ? 'Upper case' : 'Lower case'
    case 'hash':
      return step.algorithm.toUpperCase().replace('SHA', 'SHA-')
    default:
      return STEP_CHOICES.find((choice) => choice.step.op === step.op)?.label ?? step.op
  }
}

/**
 * Whether a typed payload carries a `#` that goes out as written. In the
 * address most servers read nothing from there on.
 */
export function cutsAddress(set: PayloadSet): boolean {
  return set.source.kind === 'list' && set.source.values.some((value) => value.includes('#')) && !(set.processing ?? []).some((step) => step.op === 'url_encode')
}

export const SOURCE_KINDS: { value: PayloadSource['kind']; label: string }[] = [
  { value: 'collection', label: 'Payload list' },
  { value: 'list',       label: 'Typed values' },
  { value: 'numbers',    label: 'Numbers' },
  { value: 'null',       label: 'Empty' },
]

/**
 * A fresh source of a kind, keeping values that carry over.
 */
export function sourceOfKind(kind: PayloadSource['kind'], previous?: PayloadSource): PayloadSource {
  switch (kind) {
    case 'collection':
      return { kind, collection_id: previous?.kind === 'collection' ? previous.collection_id : 0 }
    case 'numbers':
      return { kind, start: 1, stop: 100, step: 1, format: 'd' }
    case 'null':
      return { kind, count: 10 }
    default:
      return { kind: 'list', values: previous?.kind === 'list' ? previous.values : [] }
  }
}

/**
 * Inline list values from the editor text, one per line; a trailing
 * newline does not add an empty value.
 */
export function listValues(text: string): string[] {
  const lines = text.replace(/\r\n/g, '\n').split('\n')

  return lines.length && lines[lines.length - 1] === '' ? lines.slice(0, -1) : lines
}

/**
 * Template of a blank attack: one request with one position.
 */
export const BLANK_TEMPLATE = 'GET /?q=§test§ HTTP/1.1\r\nHost: example.com\r\n\r\n'
