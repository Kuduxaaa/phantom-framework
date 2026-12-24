/**
 * The annotation of one target or finding: loaded from the backend when
 * the object changes, kept current by `annotation.updated` events (also
 * those made by agents or in another window), with bookmark and tag
 * actions that update it from the backend's answer.
 */

import { onBeforeUnmount, ref, watch, type Ref } from 'vue'
import { realtime } from '@/api/realtime'
import type { Annotation, AnnotationEvent, AnnotationKind } from '@/api/annotationTypes'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { annotationOf, EMPTY_ANNOTATION, eventTouches, type ObjectAnnotation } from '@/utils/annotationObjects'

export function useObjectAnnotation(kind: AnnotationKind, objectId: Ref<number>) {
  const annotations = useAnnotationsStore()
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const state = ref<ObjectAnnotation>({ ...EMPTY_ANNOTATION })
  const loaded = ref<boolean>(false)

  async function load(): Promise<void> {
    const id = objectId.value

    try {
      const list = await annotations.read(kind, [id])

      if (objectId.value === id) {
        state.value = annotationOf(list, id)
        loaded.value = true
      }
    } catch (error) {
      ui.fail(error)
    }
  }

  function apply(list: Annotation[]): void {
    const found = annotationOf(list, objectId.value)

    state.value = { ...state.value, bookmarked: found.bookmarked, tag_ids: found.tag_ids }
  }

  async function toggleBookmark(): Promise<void> {
    try {
      apply(await annotations.bookmark([objectId.value], !state.value.bookmarked, kind))
    } catch (error) {
      ui.fail(error)
    }
  }

  async function removeTag(tagId: number): Promise<void> {
    try {
      apply(await annotations.retag([objectId.value], [], [tagId], kind))
    } catch (error) {
      ui.fail(error)
    }
  }

  const stop = realtime.on('annotation.updated', (message) => {
    if (eventTouches(message.data as AnnotationEvent, kind, objectId.value)) {
      void load()
    }
  })

  watch(objectId, () => {
    loaded.value = false
    state.value = { ...EMPTY_ANNOTATION }
    void load()
  }, { immediate: true })

  onBeforeUnmount(stop)

  return { state, loaded, apply, toggleBookmark, removeTag }
}
