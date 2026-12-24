/**
 * Proxy history and listener transfer types: flow summaries and details,
 * message bodies, hosts, replay, proxy status and settings, upstream TLS.
 */

import type { FlowSource } from './types'
import type { FlowKind, WsSessionSummary } from './websocketTypes'

export interface FlowSummary {
  id: number
  vault_id: number
  source: FlowSource
  method: string
  scheme: string
  host: string
  port: number
  path: string
  query: string | null
  status_code: number | null
  response_size: number
  mime_type: string | null
  duration_ms: number | null
  in_scope: boolean
  error: string | null
  intercepted: boolean
  edited: boolean
  created_at: string | null
  bookmarked?: boolean
  tag_ids?: number[]
  import_batch?: string | null
  session_label?: string | null
  kind?: FlowKind
  websocket?: WsSessionSummary | null
}

export interface MessageBody {
  encoding: 'utf-8' | 'base64'
  content: string
  size: number
  truncated: boolean
  mime?: string | null
  kind?: 'text' | 'image' | 'binary'
  content_encoding?: string | null
  decoded?: boolean
  decoded_truncated?: boolean
}

export type HeaderPair = [string, string]

export interface FlowDetail extends FlowSummary {
  url: string
  note?: string | null
  http_version: string | null
  request_headers: HeaderPair[]
  request_body: MessageBody | null
  response_headers: HeaderPair[]
  response_body: MessageBody | null
}

export interface HostSummary {
  host: string
  in_scope: boolean
  count: number
}

export interface ReplayInput {
  method: string
  url: string
  headers: HeaderPair[]
  body?: string | null
  timeout?: number
}

export interface ProxyStatus {
  running: boolean
  host: string
  port: number
  bind_host: string
  bind_port: number
  intercepting: boolean
  held: number
  vault_id: number | null
  ca_cert_url: string
  error: string | null
  session_label?: string | null
}

export interface ProxyInterface {
  address: string
  label: string
}

export interface ProxySettings {
  host: string
  port: number
  configurable: boolean
  exposed: boolean
  interfaces: ProxyInterface[]
  advertise_host: string | null
  advertise_port: number | null
  proxy_user?: string | null
  proxy_password?: string | null
}

export interface UpstreamTls {
  allow_insecure: boolean
  insecure_hosts: string[]
  ca_bundle:      string | null
  verify_default: boolean
}

export interface UpstreamTlsInput {
  allow_insecure: boolean
  insecure_hosts: string[]
  ca_bundle:      string | null
}

export interface ProxySettingsInput {
  host: string
  port: number
}

export interface FlowDeleteResult {
  deleted: number
  ids:     number[]
  /** Requests that are evidence of a finding, not deleted. */
  kept:    number[]
}

export interface FlowClearResult {
  deleted: number
  kept:    number
}

/**
 * The interception CA: fingerprint, validity and whether it should be
 * regenerated (`renew` says why).
 */
export interface ProxyCaInfo {
  subject:            string
  fingerprint:        string
  not_before:         string
  not_after:          string
  has_key_identifier: boolean
  renew:              string | null
}

/**
 * Upstream proxy for research traffic; the password is never returned.
 */
export interface UpstreamProxySettings {
  enabled:      boolean
  url:          string
  username:     string | null
  has_password: boolean
  bypass:       string[]
  socks:        boolean
}

/**
 * Upstream proxy update: `password` null keeps the saved one, '' removes it.
 */
export interface UpstreamProxyInput {
  enabled:  boolean
  url:      string
  username: string | null
  password: string | null
  bypass:   string[]
}

export interface UpstreamProxyTest {
  ok:         boolean
  message:    string
  elapsed_ms: number
}
