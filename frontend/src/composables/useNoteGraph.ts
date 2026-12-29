/**
 * The notes graph on a canvas (`useForceGraph`): nodes coloured by the
 * kind of object they are, notes labelled from a moderate zoom, a click
 * opens the object.
 */

import type { Ref } from 'vue'
import type { NoteLinkKind } from '@/api/notesTypes'
import { useForceGraph } from '@/composables/useForceGraph'
import type { GraphPoint, GraphView } from '@/utils/notes/graph'

export const KIND_COLOUR: Record<NoteLinkKind, string> = {
  note:       '--fg',
  finding:    '--accent',
  flow:       '--sev-info',
  target:     '--ok',
  scan:       '--warn',
  asset:      '--sev-low',
  payloads:   '--fg-muted',
  attack:     '--sev-high',
  repeater:   '--fg-subtle',
  comparison: '--sev-medium',
  file:       '--fg-faint',
}

interface Options {
  canvas: Ref<HTMLCanvasElement | null>
  view:   Ref<GraphView | null>
  active: Ref<string | null>
  open:   (point: GraphPoint) => void
}

export function useNoteGraph({ canvas, view, active, open }: Options) {
  return useForceGraph<GraphPoint>({
    canvas,
    view,
    active,
    open:       (point) => open(point),
    colourOf:   (point) => KIND_COLOUR[point.kind],
    earlyLabel: (point) => point.kind === 'note',
  })
}
