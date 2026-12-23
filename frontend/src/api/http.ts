/**
 * HTTP client for the Phantom API.
 *
 * Every request goes through `request`, which serialises JSON, decodes the
 * backend's uniform error body and throws `ApiError`. Components never call
 * `fetch` directly.
 *
 * Reads (GET) give up after `READ_TIMEOUT_MS` with an `ApiError` of code
 * `timeout`. A backend that accepts connections but does not answer (a
 * worker stuck in a reload) would otherwise keep requests open forever;
 * the browser allows only six connections per host, shared with the
 * interface's own scripts, so a few stuck reads were enough to stop the
 * whole interface from loading anything. Writes keep no deadline unless
 * the caller sets `timeout`, since some (a send, an export) legitimately
 * take long.
 */

export const API_BASE = '/api/v1'

/**
 * The access session ended (the token changed or the cookie was
 * cleared): reload, so the sign-in screen shows (`api/access.ts`).
 */
export function sessionEnded(): void {
  window.location.reload()
}

export const READ_TIMEOUT_MS = 30_000

/**
 * Error returned by the API (or by the network).
 */
export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly details: unknown

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message)

    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.details = details
  }
}

type Query = Record<string, string | number | boolean | null | undefined | Array<string | number>>

interface RequestOptions {
  query?:   Query
  body?:    unknown
  signal?:  AbortSignal
  headers?: Record<string, string>
  timeout?: number
}

interface Deadline {
  signal:   AbortSignal
  expired:  () => boolean
  release:  () => void
}

/**
 * A signal that aborts when the caller's signal does or when `timeout`
 * milliseconds pass (0: never).
 */
function deadline(timeout: number, outer?: AbortSignal): Deadline {
  const controller = new AbortController()
  const relay = (): void => controller.abort(outer?.reason)

  let expired = false

  const timer = timeout > 0
    ? setTimeout(() => {
      expired = true
      controller.abort()
    }, timeout)
    : undefined

  if (outer?.aborted) {
    controller.abort(outer.reason)
  } else {
    outer?.addEventListener('abort', relay, { once: true })
  }

  return {
    signal:  controller.signal,
    expired: () => expired,
    release: () => {
      clearTimeout(timer)
      outer?.removeEventListener('abort', relay)
    },
  }
}

/**
 * The error of a request that did not finish: a timeout, the caller's
 * abort, a network failure while connecting, or (once answered) the
 * error as raised.
 */
function failure(error: unknown, limit: Deadline, answered: boolean): unknown {
  if (limit.expired()) {
    return new ApiError(0, 'timeout', 'The Phantom backend did not answer in time')
  }

  if (answered || error instanceof ApiError || (error as Error).name === 'AbortError') {
    return error
  }

  return new ApiError(0, 'network', 'Cannot reach the Phantom backend')
}

/**
 * Build a query string, skipping empty values and repeating array keys.
 */
function buildQuery(query?: Query): string {
  if (!query) {
    return ''
  }

  const params = new URLSearchParams()

  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === '') {
      continue
    }

    if (Array.isArray(value)) {
      value.forEach((item) => params.append(key, String(item)))
    } else {
      params.append(key, String(value))
    }
  }

  const text = params.toString()

  return text ? `?${text}` : ''
}

/**
 * Turn a failed response into an ApiError.
 */
async function toError(response: Response): Promise<ApiError> {
  try {
    const payload = await response.json()

    if (payload?.error) {
      return new ApiError(response.status, payload.error.code, payload.error.message, payload.error.details)
    }

    if (Array.isArray(payload?.detail)) {
      const first = payload.detail[0]
      const field = Array.isArray(first?.loc) ? first.loc.slice(1).join('.') : ''
      const message = field ? `${field}: ${first.msg}` : String(first?.msg ?? 'Invalid input')

      return new ApiError(response.status, 'invalid_input', message, payload.detail)
    }
  } catch {
    return new ApiError(response.status, 'http_error', response.statusText || 'Request failed')
  }

  return new ApiError(response.status, 'http_error', response.statusText || 'Request failed')
}

const KEEPALIVE_LIMIT = 60_000

let leaving = false

/**
 * Whether the page is being left. A small write started now is sent with
 * `keepalive`, so the browser finishes it after the page is gone.
 */
export function setLeaving(value: boolean): void {
  leaving = value
}

/**
 * Perform a request against the API: JSON, form data, or raw bytes for a Blob.
 */
export async function request<T>(method: string, path: string, options: RequestOptions = {}): Promise<T> {
  const raw = options.body instanceof FormData || options.body instanceof Blob
  const json: Record<string, string> = options.body === undefined || options.body instanceof FormData
    ? {}
    : { 'Content-Type': options.body instanceof Blob ? 'application/octet-stream' : 'application/json' }
  const limit = deadline(options.timeout ?? (method === 'GET' ? READ_TIMEOUT_MS : 0), options.signal)

  let answered = false

  try {
    const body = options.body === undefined ? undefined : raw ? (options.body as BodyInit) : JSON.stringify(options.body)

    const response = await fetch(`${API_BASE}${path}${buildQuery(options.query)}`, {
      method,
      signal: limit.signal,
      headers: { ...json, ...options.headers },
      body,
      keepalive: leaving && typeof body === 'string' && body.length < KEEPALIVE_LIMIT,
    })

    answered = true

    if (!response.ok) {
      const error = await toError(response)

      if (error.status === 401 && error.code === 'login_required') {
        sessionEnded()
      }

      throw error
    }

    if (response.status === 204) {
      return undefined as T
    }

    return (await response.json()) as T
  } catch (error) {
    throw failure(error, limit, answered)
  } finally {
    limit.release()
  }
}

/**
 * Check that a download will succeed: read only the status and headers,
 * then cancel the body. Errors become ApiError with the backend message.
 */
export async function probe(url: string): Promise<Headers> {
  const controller = new AbortController()

  let response: Response

  try {
    response = await fetch(url, { signal: controller.signal })
  } catch {
    throw new ApiError(0, 'network', 'Cannot reach the Phantom backend')
  }

  if (!response.ok) {
    throw await toError(response)
  }

  controller.abort()

  return response.headers
}

/**
 * Download a text export (with the API's error handling), for exports
 * the interface renders further, such as a note's HTML and PDF.
 */
export async function fetchText(url: string): Promise<{ text: string; headers: Headers }> {
  let response: Response

  try {
    response = await fetch(url)
  } catch {
    throw new ApiError(0, 'network', 'Cannot reach the Phantom backend')
  }

  if (!response.ok) {
    throw await toError(response)
  }

  return { text: await response.text(), headers: response.headers }
}

/**
 * GET a download as bytes, with its response headers.
 */
export async function fetchBlob(url: string): Promise<{ blob: Blob; headers: Headers }> {
  let response: Response

  try {
    response = await fetch(url)
  } catch {
    throw new ApiError(0, 'network', 'Cannot reach the Phantom backend')
  }

  if (!response.ok) {
    throw await toError(response)
  }

  return { blob: await response.blob(), headers: response.headers }
}

export const http = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal, timeout?: number) => request<T>('GET', path, { query, signal, timeout }),
  post: <T>(path: string, body?: unknown, query?: Query, headers?: Record<string, string>) =>
    request<T>('POST', path, { body: body ?? {}, query, headers }),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, { body: body ?? {} }),
  patch: <T>(path: string, body: unknown) => request<T>('PATCH', path, { body }),
  delete: <T = void>(path: string) => request<T>('DELETE', path),
  /**
   * Send a file's bytes as the raw body (`application/octet-stream`), without a deadline.
   */
  upload: <T>(path: string, body: Blob, query?: Query, method = 'POST') => request<T>(method, path, { body, query, timeout: 0 }),
}
