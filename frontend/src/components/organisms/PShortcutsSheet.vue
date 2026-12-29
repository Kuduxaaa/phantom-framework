<script setup lang="ts">
/**
 * Every keyboard shortcut of the interface, grouped (general, pages,
 * lists, editing) and read from the shortcut registry, with a filter.
 * Opened with ? anywhere outside a text field, or from the palette.
 */

import { computed, ref } from 'vue'
import PComposer from './PComposer.vue'
import { isSetUp } from '@/composables/useModules'
import { t } from '@/i18n'
import { SHORTCUT_GROUPS, type Shortcut, type ShortcutGroup, keysText, shortcuts } from '@/utils/shortcuts'

interface Props {
  open: boolean
}

defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const query = ref<string>('')

const groups = computed<{ id: ShortcutGroup; items: Shortcut[] }[]>(() => {
  const needle = query.value.trim().toLowerCase()
  const all = shortcuts().filter((item) => isSetUp(item.id.replace('go-', ''))).filter((item) => !needle || item.label.toLowerCase().includes(needle) || keysText(item.keys).toLowerCase().includes(needle))

  return SHORTCUT_GROUPS.map((id) => ({ id, items: all.filter((item) => item.group === id) })).filter((group) => group.items.length)
})
</script>

<template>
  <PComposer
    :open="open"
    :title="t('shell.shortcuts.title')"
    :description="t('shell.shortcuts.description')"
    @update:open="(value: boolean) => emit('update:open', value)"
  >
    <input v-model="query" class="p-keys__filter" type="search" :placeholder="t('shell.shortcuts.filter')" :aria-label="t('shell.shortcuts.filter')" />

    <section v-for="group in groups" :key="group.id" class="p-composer-section">
      <h3 class="p-keys__group">{{ t(`shell.shortcuts.groups.${group.id}`) }}</h3>
      <dl class="p-keys__list">
        <div v-for="item in group.items" :key="item.id" class="p-keys__row">
          <dt>{{ item.label }}</dt>
          <dd>
            <kbd v-for="(key, index) in keysText(item.keys).split(' ')" :key="index">{{ key }}</kbd>
          </dd>
        </div>
      </dl>
    </section>

    <p v-if="!groups.length" class="p-keys__empty">{{ t('shell.shortcuts.none') }}</p>
  </PComposer>
</template>

<style scoped>
.p-keys__filter {
  width: 100%;
  height: 32px;
  margin-bottom: 8px;
  padding: 0 10px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-keys__filter:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-keys__group {
  margin: 0 0 6px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-keys__list {
  display: flex;
  flex-direction: column;
  margin: 0;
}

.p-keys__row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 6px 2px;
  border-bottom: 1px solid var(--line);
}

.p-keys__row:last-child {
  border-bottom: 0;
}

.p-keys__row dt {
  font-size: var(--t-base);
  color: var(--fg);
}

.p-keys__row dd {
  display: flex;
  flex-shrink: 0;
  gap: 4px;
  margin: 0;
}

.p-keys__row kbd {
  min-width: 22px;
  padding: 2px 6px;
  border-radius: var(--r-1);
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--line), 0 1px 0 var(--line);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  text-align: center;
  color: var(--fg-muted);
}

.p-keys__empty {
  margin: 12px 0 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
