/**
 * Intruder results in the shapes other tools take: a result as a flow
 * (for Repeater and the Comparer, never stored), the marks of its
 * payloads, and a prefilled finding.
 */

import type { Attack, AttackResult, AttackResultDetail } from '@/api/intruderTypes'
import type { FlowDetail } from '@/api/types'
import { requestVersion } from './requestVersion'

/**
 * Path and query of a sent address exactly as they went out. `URL` would
 * resolve dot segments and split off everything from a `#`, so a payload
 * would not show as it was sent.
 */
export function targetParts(address: string): [path: string, query: string | null] {
  const target = address.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '') || '/'
  const mark = target.indexOf('?')

  return mark < 0 ? [target, null] : [target.slice(0, mark) || '/', target.slice(mark + 1) || null]
}

/**
 * A result shaped like a history flow, so Repeater and the Comparer can
 * show it. It is not saved; `id` is negative to keep it apart from real
 * flows.
 */
export function resultAsFlow(result: AttackResultDetail, attack: Attack): FlowDetail {
  const url = new URL(result.url, `${attack.scheme}://${attack.host}:${attack.port}`)
  const [path, query] = targetParts(result.url)

  return {
    id:               -(attack.id * 1_000_000 + result.index),
    source:           'replay',
    method:           result.method,
    scheme:           url.protocol.replace(':', ''),
    host:             url.hostname,
    port:             Number(url.port) || (url.protocol === 'https:' ? 443 : 80),
    path,
    query,
    url:              result.url,
    status_code:      result.status_code || null,
    response_size:    result.length,
    mime_type:        result.mime_type,
    duration_ms:      result.duration_ms,
    in_scope:         true,
    error:            result.error,
    intercepted:      false,
    edited:           false,
    created_at:       result.observed_at,
    http_version:     requestVersion(attack.template) ?? 'HTTP/1.1',
    request_headers:  result.request_headers,
    request_body:     result.request_body,
    response_headers: result.response_headers,
    response_body:    result.response_body,
  } as FlowDetail
}

/**
 * The payload values of a result, for highlighting in the viewer.
 */
export function payloadMarks(result: AttackResult): string[] {
  return [...new Set(result.payloads.map((payload) => payload.value).filter((value) => value.length >= 2))]
}

/**
 * Short text of a result's payloads: "§1 admin · §2 7". The baseline row
 * (a negative index) is the original request, with no payloads.
 */
export function payloadSummary(result: AttackResult): string {
  if (result.index < 0) {
    return 'Original request (base values)'
  }

  return result.payloads.map((payload) => `§${payload.position} ${payload.value || '∅'}`).join(' · ')
}

/**
 * How a result refers to itself in prose: the original request for the
 * baseline, otherwise its request number.
 */
export function resultLabel(index: number): string {
  return index < 0 ? 'the original request' : `request #${index}`
}

/**
 * A signed difference against the baseline, or an empty string when there
 * is nothing to compare or the values are equal.
 */
export function diffLabel(value: number | null, base: number | null | undefined): string {
  if (value === null || base === null || base === undefined) {
    return ''
  }

  const delta = value - base

  if (delta === 0) {
    return ''
  }

  return delta > 0 ? `+${delta.toLocaleString()}` : `\u2212${Math.abs(delta).toLocaleString()}`
}

/**
 * Fields of a finding prefilled from a result.
 */
export function findingPrefill(result: AttackResultDetail, attack: Attack): Record<string, string> {
  const payloads = result.payloads.map((payload) => `- position ${payload.position}: ${payload.value}`).join('\n')

  return {
    title:       `Different response from ${attack.name}`,
    affectedUrl: result.url,
    description: `Intruder attack "${attack.name}", ${resultLabel(result.index)}, answered ${result.status_code ?? 'no status'} with ${result.length} bytes${result.matched.length ? `, matching ${result.matched.join(', ')}` : ''}.\n\nPayloads:\n${payloads}`,
    poc:         `${result.method} ${result.url}`,
  }
}
