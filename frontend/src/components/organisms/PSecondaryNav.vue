<script setup lang="ts">
/**
 * A page's own list (scan history, workflows, notes, filters...), shown
 * as a column at the start of the workspace sheet, so the sidebar stays
 * the same on every page. The page keeps owning its content: it is
 * rendered here and teleported into the column (`#p-page-list` in
 * `AppLayout`), or in a narrow window into the sheet that unfolds from
 * the page's name in the top bar (`#p-page-drop`), under the page's title (or its group's name, with the
 * group's tabs below: `PGroupTabs`) with an optional `action` slot
 * (usually a "+" button) and footer text. Up and Down move between its
 * rows. The column folds to a narrow strip (`usePageList`) that shows the
 * page's `rail` slot, if it has one, so the page keeps its room. With
 * `fill` the list is as tall as the column and scrolls inside itself, for
 * a page that draws only the rows in view.
 */

import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useArrowNavigation } from '@/composables/useArrowNavigation'
import PIcon from '@/components/atoms/PIcon.vue'
import PGroupTabs from '@/components/shell/PGroupTabs.vue'
import { t } from '@/i18n'
import { usePageList } from '@/composables/usePageList'
import { useShellPlace } from '@/composables/useShellPlace'
import { useViewport } from '@/composables/useViewport'

interface Props {
  title:   string
  footer?: string
  fill?:   boolean
}

defineProps<Props>()

const { narrow } = useViewport()
const { view, group } = useShellPlace()

const { folded, toggle, present, open } = usePageList()

onMounted(() => {
  present.value += 1
})

onBeforeUnmount(() => {
  present.value -= 1
  open.value = false
})

const root = ref<HTMLElement | null>(null)

useArrowNavigation(root, 'button.p-nav-row, button.p-proxy-nav__item')
</script>

<template>
  <Teleport defer :to="narrow ? '#p-page-drop' : '#p-page-list'">
    <div v-if="folded && !narrow" class="p-page-rail">
      <button type="button" class="p-page-fold" :aria-label="t('shell.list.show', { title })" :title="t('shell.list.show', { title })" @click="toggle"><PIcon name="chevron-right" :size="14" /></button>
      <slot name="rail" />
    </div>

    <section v-show="!folded || narrow" ref="root" class="p-page-list" :class="{ 'is-fill': fill }" :aria-label="title">
      <header class="p-page-list__head">
        <span>{{ group?.label ?? title }}</span>
        <slot name="action" />
      </header>

      <div class="p-page-list__body">
        <PGroupTabs v-if="group" :group="group" :view="view" />
        <slot />
      </div>

      <footer v-if="footer || !narrow" class="p-page-list__foot">
        <span>{{ footer }}</span>
        <button v-if="!narrow" type="button" class="p-page-fold is-quiet" :aria-label="t('shell.list.hide')" :title="t('shell.list.hide')" @click="toggle"><PIcon name="chevron-left" :size="14" /></button>
      </footer>
    </section>
  </Teleport>
</template>

<style scoped>
.p-page-rail {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 2px;
  padding-top: 12px;
}

.p-page-fold {
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease), opacity var(--dur-fast) var(--ease);
}

.p-page-fold:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-page-fold.is-quiet {
  opacity: 0;
}

.p-page-list:hover .p-page-fold.is-quiet,
.p-page-fold.is-quiet:focus-visible {
  opacity: 1;
}

@media (hover: none) {
  .p-page-fold.is-quiet {
    opacity: 1;
  }
}

.p-page-list {
  background: inherit;
  display: flex;
  flex-direction: column;
  min-height: 100%;
}

.p-page-list.is-fill {
  height: 100%;
}

:global(.p-app__drop) .p-page-list.is-fill {
  height: min(60dvh, 500px);
}

.p-page-list__head {
  position: sticky;
  top: 0;
  z-index: 2;
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-shrink: 0;
  height: 48px;
  margin: 0 -9px 4px -10px;
  padding: 4px 18px 0;
  background: inherit;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-page-list__head > span {
  flex: 1;
}

.p-page-list__body {
  flex: 1;
  min-height: 0;
}

.p-page-list__foot {
  position: sticky;
  bottom: -10px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-height: 44px;
  margin: 8px -9px -10px -10px;
  padding: 0 10px 4px 18px;
  background: inherit;
  font-size: var(--t-xs);
  color: var(--fg-faint);
}
</style>
