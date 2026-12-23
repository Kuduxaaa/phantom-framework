/**
 * A link in a note is a widget of the editor. The editor opens it on
 * mousedown, so that event, and only that one, has to reach the editor.
 */

import { describe, expect, it } from 'vitest'
import { RefWidget } from '@/utils/notes/live/widgets'

describe('RefWidget', () => {
  const widget = new RefWidget('asset', 1, 'example.com', true)

  it('lets the editor see the press that opens the link', () => {
    expect(widget.ignoreEvent(new Event('mousedown'))).toBe(false)
  })

  it('keeps every other event away from the editor', () => {
    expect(widget.ignoreEvent(new Event('click'))).toBe(true)
    expect(widget.ignoreEvent(new Event('mouseup'))).toBe(true)
  })
})
