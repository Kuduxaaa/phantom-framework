<script setup lang="ts" generic="A extends string">
/**
 * The menu content of one object row: the object named on top, then
 * its items (built once per kind, `utils/menus`), with icons, shortcuts,
 * one level of submenus and a check on the current choice. The same
 * items render as the row's right-click menu (`variant="context"`, put
 * inside the row's `ContextMenu`) and its ⋯ menu (`variant="dropdown"`,
 * inside a `DropdownMenu`). Picking an item emits its id; the row runs it.
 *
 * Items marked `handoff` open another surface (a rename field, an
 * in-place confirmation, a dialog): the menu then leaves focus alone as
 * it closes, so that surface keeps it.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  ContextMenuContent, ContextMenuItem, ContextMenuLabel, ContextMenuSeparator, ContextMenuShortcut,
  ContextMenuSub, ContextMenuSubContent, ContextMenuSubTrigger,
} from '@/components/ui/context-menu'
import {
  DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuShortcut,
  DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger,
} from '@/components/ui/dropdown-menu'
import type { MenuItem } from '@/utils/menus/types'

interface Props {
  items:    MenuItem<A>[]
  label?:   string
  mono?:    boolean
  variant?: 'context' | 'dropdown'
  width?:   string
}

const props = withDefaults(defineProps<Props>(), {
  label:   '',
  mono:    false,
  variant: 'context',
  width:   'w-60',
})

const emit = defineEmits<{ pick: [id: A] }>()

const CONTEXT = {
  content: ContextMenuContent, item: ContextMenuItem, label: ContextMenuLabel, separator: ContextMenuSeparator, shortcut: ContextMenuShortcut,
  sub: ContextMenuSub, subContent: ContextMenuSubContent, subTrigger: ContextMenuSubTrigger,
}

const DROPDOWN = {
  content: DropdownMenuContent, item: DropdownMenuItem, label: DropdownMenuLabel, separator: DropdownMenuSeparator, shortcut: DropdownMenuShortcut,
  sub: DropdownMenuSub, subContent: DropdownMenuSubContent, subTrigger: DropdownMenuSubTrigger,
}

const parts = computed(() => (props.variant === 'context' ? CONTEXT : DROPDOWN))

let handoff = false

function pick(item: MenuItem<A>): void {
  handoff = Boolean(item.handoff)
  emit('pick', item.id)
}

function settleFocus(event: Event): void {
  if (handoff) {
    event.preventDefault()
  }

  handoff = false
}
</script>

<template>
  <component :is="parts.content" :class="width" :align="variant === 'dropdown' ? 'end' : undefined" @close-auto-focus="settleFocus">
    <component :is="parts.label" v-if="label" class="p-object-menu__label" :class="{ 'is-mono': mono }">{{ label }}</component>

    <template v-for="item in items" :key="item.id">
      <component :is="parts.separator" v-if="item.separated" class="bg-hair" />

      <component :is="parts.sub" v-if="item.children">
        <component :is="parts.subTrigger" class="gap-2" :disabled="item.disabled">
          <PIcon v-if="item.icon" :name="item.icon" :size="14" />
          {{ item.label }}
        </component>
        <component :is="parts.subContent" class="w-52">
          <template v-for="child in item.children" :key="child.id">
            <component :is="parts.separator" v-if="child.separated" class="bg-hair" />
            <component :is="parts.item" :disabled="child.disabled" :class="{ 'p-object-menu__danger': child.danger }" @select="pick(child)">
              <PIcon v-if="child.icon" :name="child.icon" :size="14" />
              {{ child.label }}
              <PIcon v-if="child.checked" name="check" :size="13" class="p-object-menu__check" />
            </component>
          </template>
        </component>
      </component>

      <component
        :is="parts.item"
        v-else
        :disabled="item.disabled"
        :class="{ 'p-object-menu__danger': item.danger, 'p-object-menu__risky': item.risky }"
        @select="pick(item)"
      >
        <PIcon v-if="item.icon" :name="item.icon" :size="14" />
        {{ item.label }}
        <PIcon v-if="item.checked" name="check" :size="13" class="p-object-menu__check" />
        <component :is="parts.shortcut" v-else-if="item.shortcut">{{ item.shortcut }}</component>
      </component>
    </template>
  </component>
</template>

<style>
.p-object-menu__label {
  max-width: 100%;
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}

.p-object-menu__label.is-mono {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  font-weight: 500;
  letter-spacing: 0;
  text-transform: none;
}

.p-object-menu__check {
  margin-left: auto;
  color: var(--fg);
}

.p-object-menu__danger,
.p-object-menu__danger > .p-icon:first-child {
  color: var(--err) !important;
}

.p-object-menu__risky {
  color: var(--warn);
}
</style>
