/**
 * Words for the steps taken in the research browser.
 */

import type { BrowserStep, StepRequest } from '@/api/driveTypes'

const VERBS: Record<string, string> = {
  open: 'Opened', click: 'Clicked', fill: 'Typed into', select: 'Chose', press: 'Pressed', hover: 'Pointed at',
  scroll: 'Scrolled', back: 'Went back', forward: 'Went forward', reload: 'Reloaded', wait: 'Waited',
}

/**
 * An address without its scheme, short enough for one line.
 */
export function shortUrl(url: string): string {
  return url.replace(/^https?:\/\//, '').replace(/\/$/, '')
}

export function stepTitle(step: BrowserStep): string {
  const target = step.target ?? ''

  return `${VERBS[step.action] ?? step.action} ${step.action === 'open' ? shortUrl(target) : target}`.trim()
}

/**
 * The requests worth reading first: pages and calls, not pictures and
 * styles; what was held back always.
 */
export function mainRequests(step: BrowserStep): StepRequest[] {
  return step.requests.filter((item) => item.held || item.blocked || ['Document', 'XHR', 'Fetch'].includes(item.kind))
}

/**
 * The path of a request, with its host only when it is another one.
 */
export function requestPath(item: StepRequest, page: string | null): string {
  try {
    const url = new URL(item.url)

    return page && new URL(page).host === url.host ? url.pathname + url.search : `${url.host}${url.pathname}`
  } catch {
    return item.url
  }
}

/**
 * A key the live view passes on, or null for one the interface keeps.
 */
export function forwardedKey(event: Pick<KeyboardEvent, 'key' | 'ctrlKey' | 'metaKey' | 'altKey'>): { kind: 'text' | 'key'; text: string } | null {
  if (event.ctrlKey || event.metaKey || event.altKey) {
    return null
  }

  if (event.key.length === 1) {
    return { kind: 'text', text: event.key }
  }

  return ['Enter', 'Backspace', 'Tab', 'Escape', 'Delete', 'Home', 'End', 'PageUp', 'PageDown', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight'].includes(event.key) ? { kind: 'key', text: event.key } : null
}
