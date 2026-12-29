<script setup lang="ts">
/**
 * Command palette (Ctrl/Cmd+K).
 *
 * Every entry does something real: navigate, open a creation dialog,
 * control the proxy, switch workspace, or jump to a target, finding or
 * signature from the active workspace. Arrow keys move the highlight, Enter
 * runs it, Escape closes.
 */
import { computed, nextTick, ref, watch } from 'vue'
import PIcon from '../atoms/PIcon.vue'
import PKbd from '../atoms/PKbd.vue'
import PPaletteGroup from './PPaletteGroup.vue'
import { usePaletteCommands, type Command } from '@/composables/usePaletteCommands'
import { useReturnFocus } from '@/composables/useReturnFocus'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'

const ui = useUiStore()

const query = ref<string>('')
const cursor = ref<number>(0)
const inputRef = ref<HTMLInputElement | null>(null)
const resultsRef = ref<HTMLElement | null>(null)

const { matches, grouped, ordered } = usePaletteCommands(query)

const open = computed<boolean>(() => ui.paletteOpen)
const { restore } = useReturnFocus(open)

watch(() => ui.paletteOpen, (open) => {
    if (!open) {
      void nextTick(() => restore())

      return
    }

    query.value = ''
    cursor.value = 0

    void nextTick(() => inputRef.value?.focus())
  },
)

watch(query, () => (cursor.value = 0))

async function run(cmd: Command | undefined): Promise<void> {
  if (!cmd) {
    return
  }

  ui.closePalette()
  await cmd.run()
}

async function onKeydown(event: KeyboardEvent): Promise<void> {
  if (event.key === 'Escape') {
    ui.closePalette()

    return
  }

  if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault()

    const size = ordered.value.length || 1
    cursor.value = (cursor.value + (event.key === 'ArrowDown' ? 1 : -1) + size) % size

    await nextTick()
    resultsRef.value?.querySelector('.is-active')?.scrollIntoView({ block: 'nearest' })

    return
  }

  if (event.key === 'Enter') {
    event.preventDefault()
    await run(ordered.value[cursor.value])
  }
}
</script>

<template>
  <Teleport to="body">
    <Transition name="p-palette">
      <div v-if="ui.paletteOpen" class="p-palette" @click.self="ui.closePalette()">
      <div class="p-palette__panel" role="dialog" aria-modal="true" :aria-label="t('palette.label')" @click.stop>
        <div class="p-palette__search">
          <PIcon name="search" :size="14" />
          <input
            ref="inputRef"
            v-model="query"
            class="p-palette__input"
            :placeholder="t('palette.placeholder')"
            role="combobox"
            :aria-label="t('palette.input')"
            aria-autocomplete="list"
            aria-expanded="true"
            aria-controls="phantom-palette-results"
            :aria-activedescendant="ordered[cursor] ? `palette-option-${ordered[cursor]!.id}` : undefined"
            @keydown="onKeydown"
          />
          <PKbd>esc</PKbd>
        </div>

        <div id="phantom-palette-results" ref="resultsRef" class="p-palette__results" role="listbox" :aria-label="t('palette.results')">
          <template v-for="(items, group) in grouped" :key="group">
            <PPaletteGroup
              :group="group"
              :items="items"
              :active-id="ordered[cursor]?.id"
              @hover="(cmd) => (cursor = ordered.indexOf(cmd))"
              @run="run"
            />
          </template>

          <div v-if="!matches.length" class="p-palette__empty">
            {{ t('palette.empty', { query }) }}
          </div>
        </div>

        <footer class="p-palette__footer">
          <span class="p-palette__hint"><PKbd>↑</PKbd><PKbd>↓</PKbd> {{ t('palette.navigate') }}</span>
          <span class="p-palette__hint"><PKbd>↵</PKbd> {{ t('palette.select') }}</span>
          <span class="p-palette__spacer" />
          <span>{{ t('palette.count', { count: matches.length }) }}</span>
        </footer>
      </div>
    </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.p-palette {
  position: fixed;
  inset: 0;
  z-index: 100;
  background: var(--overlay);
  backdrop-filter: var(--overlay-blur);
  -webkit-backdrop-filter: var(--overlay-blur);
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding-top: min(15vh, 120px);
}

.p-palette__panel {
  width: 620px;
  max-width: calc(100vw - 32px);
  max-height: 70vh;
  background: var(--floating);
  border-radius: var(--r-4);
  overflow: hidden;
  display: flex;
  flex-direction: column;
  box-shadow: var(--shadow-floating);
}

.p-palette-enter-active {
  transition: opacity 200ms var(--ease-out);
}

.p-palette-leave-active {
  transition: opacity 140ms var(--ease);
}

.p-palette-enter-active .p-palette__panel {
  transition: transform 240ms var(--ease-out);
}

.p-palette-leave-active .p-palette__panel {
  transition: transform 140ms var(--ease);
}

.p-palette-enter-from,
.p-palette-leave-to {
  opacity: 0;
}

.p-palette-enter-from .p-palette__panel {
  transform: translateY(-8px) scale(0.97);
}

.p-palette-leave-to .p-palette__panel {
  transform: scale(0.98);
}

.p-palette__search {
  display: flex;
  align-items: center;
  gap: 12px;
  height: 56px;
  flex-shrink: 0;
  padding: 0 18px;
  border-bottom: 1px solid var(--line);
  color: var(--fg-subtle);
}

.p-palette__input {
  flex: 1;
  min-width: 0;
  height: 100%;
  padding: 0;
  border: 0;
  background: transparent;
  outline: none;
  font-size: var(--t-lg);
  color: var(--fg);
}

.p-palette__results {
  overflow-y: auto;
  flex: 1;
  min-height: 0;
  padding: 6px 0;
}

.p-palette__empty {
  padding: var(--s-9) var(--s-7);
  text-align: center;
  color: var(--fg-subtle);
  font-size: var(--t-sm);
}

.p-palette__footer {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 14px;
  padding: 8px 16px;
  border-top: 1px solid var(--line);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
}

.p-palette__hint {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.p-palette__spacer {
  flex: 1;
}
</style>
