<script setup lang="ts">
/**
 * Tag popover for one or more annotated objects: captured requests by
 * default, or targets and findings with `kind`.
 *
 * The trigger is the default slot. Toggling a tag adds it to, or removes
 * it from, every target in one batch request; creating a tag creates it
 * in the workspace and adds it at once. `open` is bound with `v-model` so the
 * `T` shortcut can open it.
 */

import { computed, ref } from 'vue'
import PTagPicker from './PTagPicker.vue'
import type { Annotation, AnnotationKind, TagColor } from '@/api/annotationTypes'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'

interface Props {
  targets: { id: number; tag_ids: number[] }[]
  kind?:   AnnotationKind
  align?:  'start' | 'center' | 'end'
  side?:   'top' | 'bottom' | 'left' | 'right'
}

const props = withDefaults(defineProps<Props>(), {
  kind:  'flow',
  align: 'start',
  side:  'bottom',
})

const emit = defineEmits<{ changed: [annotations: Annotation[]] }>()

const open = defineModel<boolean>('open', { default: false })

const annotations = useAnnotationsStore()
const ui = useUiStore()

const busy = ref<boolean>(false)

const ids = computed<number[]>(() => props.targets.map((target) => target.id))

async function run(action: () => Promise<void>): Promise<void> {
  busy.value = true

  try {
    await action()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

function toggle(tagId: number, add: boolean): void {
  void run(async () => emit('changed', await annotations.retag(ids.value, add ? [tagId] : [], add ? [] : [tagId], props.kind)))
}

function create(name: string, color: TagColor): void {
  void run(async () => {
    const tag = await annotations.createTag(name, color)

    emit('changed', await annotations.retag(ids.value, [tag.id], [], props.kind))
  })
}

/**
 * Close the popover and open the tag manager.
 */
function manage(): void {
  open.value = false
  ui.open('tags')
}
</script>

<template>
  <Popover v-model:open="open">
    <PopoverTrigger as-child>
      <slot />
    </PopoverTrigger>

    <PopoverContent :align="align" :side="side" class="p-0">
      <PTagPicker :targets="targets" :busy="busy" @toggle="toggle" @create="create" />

      <button type="button" class="p-tagpop__manage" @click="manage">Manage tags…</button>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-tagpop__manage {
  display: block;
  width: 100%;
  height: 34px;
  padding: 0 12px;
  border-top: 1px solid var(--line);
  font-size: var(--t-base);
  font-weight: 500;
  text-align: left;
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-tagpop__manage:hover {
  color: var(--fg);
  background: var(--hover);
}
</style>
