<script setup lang="ts">
/**
 * The "More" menu: every page that is not always in the sidebar. The
 * pin at the end of a row (or P on the keyboard) keeps that page in the
 * sidebar, or takes it out again. The slot is the button that opens it,
 * which opens under the mouse too, and closes when the mouse leaves both;
 * the full sidebar and the folded strip share the same menu. The pages
 * of a group follow its row.
 */

import { onBeforeUnmount, ref } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useGroupTab } from '@/composables/useGroupTab'
import { isSetUp } from '@/composables/useModules'
import { useNavPins } from '@/composables/useNavPins'
import { useShellPlace } from '@/composables/useShellPlace'
import { t } from '@/i18n'
import { shortCount, type ChannelSignal } from '@/utils/channelSignals'
import { MORE, holds, labelOf } from '@/utils/navItems'

interface Props {
  signals: Record<string, ChannelSignal | undefined>
  side?:   'right' | 'bottom'
}

withDefaults(defineProps<Props>(), { side: 'right' })

const router = useRouter()
const place = useShellPlace()
const pins = useNavPins()
const { pathOf } = useGroupTab()

const OPEN_MS = 90
const CLOSE_MS = 260
const SETTLE_MS = 500

const open = ref<boolean>(false)
let timer: ReturnType<typeof setTimeout> | undefined
let openedAt = 0
let byMouse = false

/**
 * Open or close when the mouse stays; a touch only taps.
 */
function hover(event: PointerEvent, next: boolean): void {
  if (event.pointerType !== 'mouse') {
    return
  }

  clearTimeout(timer)
  timer = setTimeout(() => {
    if (next && !open.value) {
      openedAt = Date.now()
      byMouse = true
    }

    open.value = next
  }, next ? OPEN_MS : CLOSE_MS)
}

/**
 * A click on the row right after it opened by itself keeps it open.
 */
function setOpen(next: boolean): void {
  if (!next && Date.now() - openedAt < SETTLE_MS) {
    return
  }

  clearTimeout(timer)
  byMouse = byMouse && !next
  open.value = next
}

/**
 * The mouse moved on: leave the keyboard focus where it was.
 */
function keepFocus(event: Event): void {
  if (byMouse) {
    event.preventDefault()
  }

  byMouse = false
}

function choose(path: string): void {
  openedAt = 0
  open.value = false
  void router.push(path)
}

onBeforeUnmount(() => clearTimeout(timer))

function pinLabel(id: string): string {
  return t(pins.isPinned(id) ? 'shell.sidebar.unpin' : 'shell.sidebar.pin')
}
</script>

<template>
  <DropdownMenu :open="open" :modal="false" @update:open="setOpen">
    <DropdownMenuTrigger as-child @pointerenter="hover($event, true)" @pointerleave="hover($event, false)"><slot /></DropdownMenuTrigger>
    <DropdownMenuContent :side="side" align="start" :side-offset="8" class="w-60" @pointerenter="hover($event, true)" @pointerleave="hover($event, false)" @close-auto-focus="keepFocus">
      <template v-for="item in MORE.filter((entry) => isSetUp(entry.id))" :key="item.id">
        <DropdownMenuItem
          class="p-more__item"
          :class="{ 'is-current': holds(item, place.view.value) && !('tabs' in item) }"
          @select="choose(pathOf(item))"
          @keydown.p.stop.prevent="pins.toggle(item.id)"
        >
          <PIcon :name="item.icon" :size="15" />
          <span class="p-more__label">{{ labelOf(item) }}</span>
          <span v-if="signals[item.id]?.live" class="p-more__live"><span class="sr-only">{{ t('shell.channels.live') }}</span></span>
          <span v-if="signals[item.id]?.count !== undefined" class="p-more__count">{{ shortCount(signals[item.id]?.count ?? 0) }}</span>
          <button
            type="button"
            tabindex="-1"
            class="p-more__pin"
            :class="{ 'is-pinned': pins.isPinned(item.id) }"
            :aria-label="pinLabel(item.id)"
            :aria-pressed="pins.isPinned(item.id)"
            :title="`${pinLabel(item.id)} (P)`"
            @click.stop.prevent="pins.toggle(item.id)"
            @pointerup.stop
          >
            <PIcon name="pin" :size="13" />
          </button>
        </DropdownMenuItem>
        <template v-if="'tabs' in item">
          <DropdownMenuItem v-for="tab in item.tabs" :key="tab.id" class="p-more__page" :class="{ 'is-current': tab.id === place.view.value }" @select="choose(tab.path)">{{ tab.label }}</DropdownMenuItem>
        </template>
      </template>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-more__item {
  height: 34px;
  padding-right: 4px;
}

.p-more__page {
  height: 30px;
  padding-left: 35px;
  color: var(--fg-subtle);
}

.p-more__page.is-current,
.p-more__item.is-current {
  background: var(--selected);
}

.p-more__label {
  flex: 1;
}

.p-more__live {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--ok);
}

.p-more__count {
  font-size: var(--t-sm);
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-more__pin {
  width: 26px;
  height: 26px;
  display: grid;
  place-items: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-more__pin :deep(svg) {
  color: inherit;
}

.p-more__item:hover .p-more__pin,
.p-more__item[data-highlighted] .p-more__pin,
.p-more__pin.is-pinned {
  opacity: 1;
}

.p-more__pin:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-more__pin.is-pinned {
  color: var(--fg);
}

.p-more__pin.is-pinned :deep(svg) {
  fill: currentColor;
}

@media (hover: none) {
  .p-more__pin {
    opacity: 1;
  }
}
</style>
