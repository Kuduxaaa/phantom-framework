<script setup lang="ts">
/**
 * The "More" menu: every page that is not always in the sidebar. The
 * pin at the end of a row (or P on the keyboard) keeps that page in the
 * sidebar, or takes it out again. The slot is the button that opens it,
 * so the full sidebar and the folded strip share the same menu.
 */

import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useGroupTab } from '@/composables/useGroupTab'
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

function pinLabel(id: string): string {
  return t(pins.isPinned(id) ? 'shell.sidebar.unpin' : 'shell.sidebar.pin')
}
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child><slot /></DropdownMenuTrigger>
    <DropdownMenuContent :side="side" align="start" :side-offset="8" class="w-60">
      <DropdownMenuItem
        v-for="item in MORE"
        :key="item.id"
        class="p-more__item"
        :class="{ 'is-current': holds(item, place.view.value) }"
        @select="router.push(pathOf(item))"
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
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-more__item {
  height: 34px;
  padding-right: 4px;
}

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
  font-size: 12px;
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
