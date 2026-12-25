<script setup lang="ts">
/**
 * The two kinds of AI connection as two rows of one group, each named by
 * what it does: add a model Phantom calls (Standard AI), or connect an
 * agent that calls Phantom (Bridge). Shown on the empty Connections tab,
 * and as the first step of Add connection. The arrow keys move between
 * the rows; Enter or a click picks one.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { IconName } from '@/components/icons/icon-paths'
import { t } from '@/i18n'
import './ai.css'

interface Props {
  heading?: string
}

const props = defineProps<Props>()

const emit = defineEmits<{ add: [kind: 'standard' | 'bridge'] }>()

const title = computed<string>(() => props.heading ?? t('ai.kinds.heading'))

const KINDS = computed<{ key: 'standard' | 'bridge'; icon: IconName; title: string; line: string; examples: string; action: string }[]>(() => [
  {
    key:      'standard',
    icon:     'cpu',
    title:    t('ai.kinds.standard.title'),
    line:     t('ai.kinds.standard.line'),
    examples: t('ai.kinds.standard.examples'),
    action:   t('ai.kinds.standard.action'),
  },
  {
    key:      'bridge',
    icon:     'plug',
    title:    t('ai.kinds.bridge.title'),
    line:     t('ai.kinds.bridge.line'),
    examples: t('ai.kinds.bridge.examples'),
    action:   t('ai.kinds.bridge.action'),
  },
])

/**
 * Move focus to the other row with the arrow keys.
 */
function move(event: KeyboardEvent): void {
  const rows = [...((event.currentTarget as HTMLElement).querySelectorAll<HTMLElement>('button'))]
  const index = rows.indexOf(document.activeElement as HTMLElement)

  rows[(index + 1) % rows.length]?.focus()
}
</script>

<template>
  <section class="p-ai-kinds" aria-labelledby="p-ai-kinds">
    <header class="p-block__head"><h2 id="p-ai-kinds">{{ title }}</h2></header>

    <div class="p-group p-ai-kinds__rows" @keydown.right.prevent="move" @keydown.left.prevent="move" @keydown.down.prevent="move" @keydown.up.prevent="move">
      <button v-for="kind in KINDS" :key="kind.key" type="button" class="p-group__row p-ai-kind" :data-kind="kind.key" @click="emit('add', kind.key)">
        <PIcon :name="kind.icon" :size="18" />

        <span class="p-group__text">
          <strong>{{ kind.action }}</strong>
          <small>{{ kind.line }}</small>
          <small>{{ kind.examples }}</small>
        </span>

        <span class="p-ai-kind__name">{{ kind.title }}</span>
        <PIcon name="chevron-right" :size="14" />
      </button>
    </div>
  </section>
</template>
