/**
 * Intercept transfer types: held items, their raw bodies, options,
 * filter rules, edits and release decisions.
 */

import type { HeaderPair, MessageBody } from './proxyTypes'

export type InterceptDirection = 'request' | 'response'

export interface InterceptItemSummary {
  id: number
  direction: InterceptDirection
  method: string
  url: string
  scheme: string
  host: string
  port: number
  in_scope: boolean
  status_code: number | null
  body_size: number
  body_editable: boolean
  created_at: string
  expires_at: string
}

export interface RawBody {
  encoding: 'utf-8' | 'base64'
  content: string
  size: number
}

export interface InterceptItemDetail extends InterceptItemSummary {
  http_version: string | null
  reason: string | null
  headers: HeaderPair[]
  body: MessageBody | null
  raw_body: RawBody | null
  request_headers: HeaderPair[]
  request_body: MessageBody | null
}

export interface InterceptOptions {
  enabled: boolean
  requests: boolean
  responses: boolean
  in_scope_only: boolean
  block_out_of_scope?: boolean
  timeout: number
  rules?: InterceptRule[]
}

export type InterceptRuleField = 'host' | 'method' | 'path' | 'url' | 'query' | 'header' | 'status' | 'mime' | 'body'

export type InterceptRuleOperator = 'equals' | 'contains' | 'starts_with' | 'ends_with' | 'wildcard' | 'regex'

export interface InterceptRule {
  id: string
  enabled: boolean
  action: 'include' | 'exclude'
  target: 'request' | 'response' | 'both'
  field: InterceptRuleField
  header_name?: string | null
  operator: InterceptRuleOperator
  value: string
  negate: boolean
  note?: string | null
}

export interface InterceptState extends InterceptOptions {
  held: InterceptItemSummary[]
  rules?: InterceptRule[]
}

export interface InterceptEdit {
  method?: string
  url?: string
  status_code?: number
  reason?: string
  headers?: HeaderPair[]
  body?: string
  body_encoding?: 'utf-8' | 'base64'
}

export interface InterceptReleased {
  id: number
  direction: InterceptDirection
  decision: 'forward' | 'drop'
  reason: 'user' | 'release' | 'disabled' | 'timeout' | 'stopped' | 'cancelled'
  edited: boolean
}
