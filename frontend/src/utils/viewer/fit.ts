/**
 * How the message viewer fits a narrow pane, such as the request and
 * the response side by side under the history table. Pure, so the
 * rules are tested without a browser.
 *
 * A viewer below `NARROW_VIEWER` wraps long lines by default, so a body
 * never runs out of its pane; wrapping there is its own remembered
 * preference, so turning it off in a narrow pane does not change wide
 * viewers, and the other way round. Wider viewers keep long lines on
 * one row and scroll them inside the pane.
 */

export const NARROW_VIEWER = 460

export type WrapPreference = 'wrap' | 'wrapNarrow'

/**
 * Whether a viewer of this width is narrow. Unmeasured (0) counts as wide.
 */
export function isNarrowViewer(width: number): boolean {
  return width > 0 && width < NARROW_VIEWER
}

/**
 * Which remembered wrap preference applies to a viewer of this width.
 */
export function wrapPreference(width: number): WrapPreference {
  return isNarrowViewer(width) ? 'wrapNarrow' : 'wrap'
}
