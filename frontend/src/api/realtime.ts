/**
 * Realtime client.
 *
 * Keeps one WebSocket to `/api/v1/ws`, reconnects with exponential backoff,
 * gives up on a connection attempt that is not open within
 * `CONNECT_TIMEOUT_MS` (a backend that accepts but never answers),
 * and dispatches events to handlers registered by type. Stores subscribe here; components
 * never touch the socket.
 */

import { ref, type Ref } from 'vue'
import { API_BASE, sessionEnded } from './http'
import type { RealtimeMessage } from './types'

/**
 * Close code of a socket refused for want of the access token.
 */
const SIGN_IN_REQUIRED = 4401

export type ConnectionState = 'connecting' | 'open' | 'closed'

type Handler = (message: RealtimeMessage<any>) => void

const MAX_BACKOFF_MS = 10_000
const CONNECT_TIMEOUT_MS = 10_000
const PING_INTERVAL_MS = 20_000
const SILENCE_LIMIT_MS = PING_INTERVAL_MS * 2 + 5_000

/**
 * Reconnecting WebSocket event client.
 */
export class RealtimeClient {
  readonly state: Ref<ConnectionState> = ref('closed')

  private socket: WebSocket | null = null
  private handlers = new Map<string, Set<Handler>>()
  private attempts = 0
  private reconnectTimer: number | undefined
  private connectTimer: number | undefined
  private pingTimer: number | undefined
  private lastMessageAt = 0
  private everOpened = false
  private stopped = true

  constructor(private readonly url: string) {}

  /**
   * Open the connection (idempotent).
   */
  connect(): void {
    if (!this.stopped) {
      return
    }

    this.stopped = false
    this.open()
  }

  /**
   * Close the connection and stop reconnecting.
   */
  disconnect(): void {
    this.stopped = true

    window.clearTimeout(this.reconnectTimer)
    window.clearTimeout(this.connectTimer)
    window.clearInterval(this.pingTimer)

    this.socket?.close()
    this.socket = null
    this.state.value = 'closed'
  }

  /**
   * Register a handler for an event type; returns an unsubscribe function.
   */
  on(type: string, handler: Handler): () => void {
    if (!this.handlers.has(type)) {
      this.handlers.set(type, new Set())
    }

    this.handlers.get(type)!.add(handler)

    return () => this.handlers.get(type)?.delete(handler)
  }

  /**
   * Send a client operation (the workspace context); false when the
   * socket is not open, so the caller can send again after reconnecting.
   */
  publish(payload: Record<string, unknown>): boolean {
    if (this.socket?.readyState !== WebSocket.OPEN) {
      return false
    }

    this.socket.send(JSON.stringify(payload))

    return true
  }

  private open(): void {
    this.state.value = 'connecting'

    const socket = new WebSocket(this.url)
    this.socket = socket

    window.clearTimeout(this.connectTimer)
    this.connectTimer = window.setTimeout(() => {
      if (socket.readyState === WebSocket.CONNECTING) {
        socket.close()
      }
    }, CONNECT_TIMEOUT_MS)

    socket.onopen = () => {
      if (this.socket !== socket) {
        return
      }

      window.clearTimeout(this.connectTimer)

      this.attempts = 0
      this.lastMessageAt = Date.now()
      this.state.value = 'open'

      window.clearInterval(this.pingTimer)
      this.pingTimer = window.setInterval(() => this.heartbeat(socket), PING_INTERVAL_MS)

      if (this.everOpened) {
        this.dispatch('reconnected', { type: 'reconnected', data: {} })
      }

      this.everOpened = true
    }

    socket.onmessage = (event) => {
      if (this.socket !== socket) {
        return
      }

      this.lastMessageAt = Date.now()

      let message: RealtimeMessage

      try {
        message = JSON.parse(event.data)
      } catch {
        return
      }

      this.dispatch(message.type, message)
      this.dispatch('*', message)
    }

    socket.onclose = (event) => {
      if (this.socket !== socket) {
        return
      }

      if (event.code === SIGN_IN_REQUIRED) {
        sessionEnded()

        return
      }

      window.clearTimeout(this.connectTimer)
      window.clearInterval(this.pingTimer)
      this.socket = null

      if (this.stopped) {
        return
      }

      this.state.value = 'closed'
      this.scheduleReconnect()
    }
  }

  /**
   * Send a ping, or drop a connection that has been silent too long (for
   * example a half-open socket after the machine slept).
   */
  private heartbeat(socket: WebSocket): void {
    if (Date.now() - this.lastMessageAt > SILENCE_LIMIT_MS) {
      socket.close()

      return
    }

    this.send({ op: 'ping' })
  }

  private scheduleReconnect(): void {
    const delay = Math.min(MAX_BACKOFF_MS, 500 * 2 ** this.attempts)
    this.attempts += 1

    this.reconnectTimer = window.setTimeout(() => this.open(), delay)
  }

  private dispatch(type: string, message: RealtimeMessage): void {
    this.handlers.get(type)?.forEach((handler) => handler(message))
  }

  private send(payload: Record<string, unknown>): void {
    if (this.socket?.readyState === WebSocket.OPEN) {
      this.socket.send(JSON.stringify(payload))
    }
  }
}

/**
 * Absolute WebSocket URL of the realtime endpoint for the current origin.
 */
function realtimeUrl(): string {
  const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws'

  return `${scheme}://${window.location.host}${API_BASE}/ws`
}

export const realtime = new RealtimeClient(realtimeUrl())
