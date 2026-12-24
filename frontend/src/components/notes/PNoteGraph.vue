<script setup lang="ts">
/**
 * The workspace's notes graph: every note and the requests, findings,
 * targets and other objects they reference, laid out by force.
 *
 * The legend doubles as the kind filter, a search marks matching nodes,
 * "Unlinked notes" shows notes without references. Hover focuses a node
 * and its neighbours, click opens it, the wheel zooms and the background
 * pans. The graph reloads (debounced) when notes change.
 */

import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { NoteGraph, NoteLinkKind } from '@/api/notesTypes'
import { realtime } from '@/api/realtime'
import { notesApi } from '@/api/resources'
import { KIND_COLOUR, useNoteGraph } from '@/composables/useNoteGraph'
import { useOpenObject } from '@/composables/useOpenObject'
import { useNotesStore } from '@/stores/notes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { buildGraph, type GraphPoint, type GraphView } from '@/utils/notes/graph'
import { kindLabel } from '@/utils/notes/objects'

const emit = defineEmits<{ close: [] }>()

const notes = useNotesStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()
const openObject = useOpenObject()

const canvas = ref<HTMLCanvasElement | null>(null)
const graph = shallowRef<NoteGraph | null>(null)
const loading = ref<boolean>(true)
const search = ref<string>('')
const orphans = ref<boolean>(true)
const hidden = ref<Set<NoteLinkKind>>(new Set())

const ORDER: NoteLinkKind[] = ['note', 'finding', 'flow', 'target', 'scan', 'asset', 'payloads', 'attack', 'repeater', 'comparison', 'file']

const present = computed<NoteLinkKind[]>(() => ORDER.filter((kind) => graph.value?.nodes.some((node) => node.kind === kind)))

const view = computed<GraphView | null>(() => {
  if (!graph.value) {
    return null
  }

  return buildGraph(graph.value, { kinds: new Set(ORDER.filter((kind) => !hidden.value.has(kind))), orphans: orphans.value, search: search.value })
})

const matches = computed<number>(() => view.value?.points.filter((point) => point.match).length ?? 0)
const active = computed<string | null>(() => (notes.active ? `note:${notes.active.id}` : null))
const empty = computed<boolean>(() => !loading.value && !graph.value?.edges.length)

function open(point: GraphPoint): void {
  if (!point.exists) {
    ui.notify('That object no longer exists')

    return
  }

  openObject(point.kind, point.id)
}

const graphView = useNoteGraph({ canvas, view, active, open })
const { hovered, zoom, fit, zoomBy, onDown, onMove, onUp, onWheel, leave } = graphView

function toggle(kind: NoteLinkKind): void {
  const next = new Set(hidden.value)

  next.has(kind) ? next.delete(kind) : next.add(kind)
  hidden.value = next
}

async function load(): Promise<void> {
  if (!workspace.ready) {
    return
  }

  try {
    graph.value = await notesApi.graph()
  } catch (error) {
    ui.fail(error)
  } finally {
    loading.value = false
  }
}

let timer = 0

function reload(): void {
  clearTimeout(timer)
  timer = window.setTimeout(load, 600)
}

const stops = [realtime.on('note.updated', reload), realtime.on('note.deleted', reload)]

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Escape' && !(event.target instanceof HTMLInputElement && search.value)) {
    emit('close')
  }
}

onMounted(() => {
  void load()
  window.addEventListener('keydown', onKey)
})

onBeforeUnmount(() => {
  clearTimeout(timer)
  stops.forEach((stop) => stop())
  window.removeEventListener('keydown', onKey)
})

watch(() => workspace.ready, () => ((loading.value = true), load()))
</script>

<template>
  <section class="p-graph" aria-label="Notes graph">
    <canvas
      ref="canvas"
      class="p-graph__canvas"
      :class="{ 'is-pointing': hovered }"
      role="img"
      :aria-label="`Graph of ${view?.points.length ?? 0} notes and objects with ${view?.lines.length ?? 0} links`"
      @pointerdown="onDown"
      @pointermove="onMove"
      @pointerup="onUp"
      @pointerleave="leave"
      @wheel.prevent="onWheel"
    />

    <header class="p-graph__bar">
      <div class="p-graph__title">
        <h2>Graph</h2>
        <span v-if="view">{{ view.points.length }} nodes · {{ view.lines.length }} links</span>
      </div>

      <label class="p-graph__search">
        <PIcon name="search" :size="13" />
        <input v-model="search" type="search" placeholder="Highlight…" aria-label="Highlight nodes by name" />
        <span v-if="search" class="p-graph__found">{{ matches }}</span>
      </label>

      <button type="button" class="p-graph__close" title="Back to notes (Esc)" aria-label="Back to notes" @click="emit('close')">
        <PIcon name="close" :size="14" />
      </button>
    </header>

    <div class="p-graph__legend" role="group" aria-label="Show kinds">
      <button
        v-for="kind in present"
        :key="kind"
        type="button"
        class="p-graph__kind"
        :class="{ 'is-off': hidden.has(kind) }"
        :aria-pressed="!hidden.has(kind)"
        @click="toggle(kind)"
      >
        <i :style="{ background: `var(${KIND_COLOUR[kind]})` }" />
        {{ kindLabel(kind) }}
        <span>{{ view?.counts[kind] ?? 0 }}</span>
      </button>

      <span class="p-graph__sep" aria-hidden="true" />

      <button type="button" class="p-graph__kind" :class="{ 'is-off': !orphans }" :aria-pressed="orphans" @click="orphans = !orphans">
        Unlinked notes
      </button>
    </div>

    <div class="p-graph__zoom">
      <button type="button" aria-label="Zoom out" title="Zoom out" @click="zoomBy(1 / 1.3)">−</button>
      <span>{{ Math.round(zoom * 100) }}%</span>
      <button type="button" aria-label="Zoom in" title="Zoom in" @click="zoomBy(1.3)">+</button>
      <button type="button" class="p-graph__fit" title="Fit everything" @click="fit">Fit</button>
    </div>

    <Transition name="p-graph-card">
      <aside v-if="hovered" class="p-graph__card">
        <span class="p-graph__card-kind"><i :style="{ background: `var(${KIND_COLOUR[hovered.kind]})` }" />{{ kindLabel(hovered.kind) }}</span>
        <strong>{{ hovered.label }}</strong>
        <span>{{ hovered.degree }} {{ hovered.degree === 1 ? 'link' : 'links' }} · {{ hovered.exists ? 'click to open' : 'missing' }}</span>
      </aside>
    </Transition>

    <p v-if="graph?.truncated" class="p-graph__notice">Showing the first 5,000 links.</p>

    <div v-if="empty" class="p-graph__empty">
      <h3>Nothing is linked yet</h3>
      <p>Type <code>[[</code> in a note to link a request, finding, target or another note. Links appear here as a map of your research.</p>
    </div>

    <p v-if="loading" class="p-graph__loading">Laying out…</p>
  </section>
</template>

<style scoped src="./note-graph.css"></style>
