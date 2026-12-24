<script setup lang="ts">
/**
 * One attack in the Proxy sidebar: status dot (pulsing while running),
 * name and progress. Click opens it in Intruder; right click (or
 * Shift+F10) opens its menu (`attackMenu`): rename in place (also F2),
 * pause, resume or cancel, duplicate as a draft, copy its link, attach
 * it, or delete it after a confirmation in the row (also Delete).
 */

import { computed, nextTick, ref } from 'vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { AttackSummary } from '@/api/intruderTypes'
import { intruderApi } from '@/api/resources'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useIntruderStore } from '@/stores/intruder'
import { onMenuKey } from '@/utils/menuKey'
import { attackMenu, type AttackAction } from '@/utils/menus/proxy'

interface Props {
  attack: AttackSummary
}

const props = defineProps<Props>()

const emit = defineEmits<{ pick: [id: number] }>()

const intruder = useIntruderStore()
const menu = useObjectMenu()

const mode = ref<'idle' | 'rename' | 'confirm'>('idle')
const draft = ref<string>('')
const field = ref<HTMLInputElement | null>(null)
const row = ref<HTMLButtonElement | null>(null)

const items = computed(() => attackMenu(props.attack))
const meta = computed<string>(() => {
  if (props.attack.status === 'draft') {
    return 'draft'
  }

  return props.attack.total ? `${Math.round((props.attack.sent / props.attack.total) * 100)}%` : ''
})

function refocus(): void {
  mode.value = 'idle'
  void nextTick(() => row.value?.focus())
}

async function startRename(): Promise<void> {
  draft.value = props.attack.name
  mode.value = 'rename'
  await nextTick()
  field.value?.select()
}

async function rename(): Promise<void> {
  const name = draft.value.trim()

  if (mode.value !== 'rename') {
    return
  }

  refocus()

  if (name && name !== props.attack.name) {
    await intruder.update(props.attack.id, { name }).catch(menu.ui.fail)
  }
}

/**
 * Create a draft with the attack's request, payloads, matchers and
 * options, named as a copy, and open it.
 */
async function duplicate(): Promise<void> {
  try {
    const source = await intruderApi.get(props.attack.id)
    const copy = await intruder.create({
      name:         `${source.name} (copy)`,
      scheme:       source.scheme === 'http' ? 'http' : 'https',
      host:         source.host,
      port:         source.port,
      template:     source.template,
      strategy:     source.strategy,
      payload_sets: source.payload_sets,
      matchers:     source.matchers,
      options:      source.options,
    })

    if (copy) {
      menu.ui.notify(`Created ${copy.name}`)
      emit('pick', copy.id)
    }
  } catch (error) {
    menu.ui.fail(error)
  }
}

async function remove(): Promise<void> {
  mode.value = 'idle'
  await intruder.remove(props.attack.id)
}

function run(action: AttackAction): void {
  const attack = props.attack

  switch (action) {
    case 'open':      emit('pick', attack.id); break
    case 'rename':    void startRename(); break
    case 'duplicate': void duplicate(); break
    case 'pause':
    case 'resume':
    case 'cancel':    void intruder.control(attack.id, action); break
    case 'link':      void menu.copyLink('attack', attack.id); break
    case 'attach':    menu.attach('attack', attack.id, attack.name); break
    case 'delete':    mode.value = 'confirm'; break
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'F2') {
    event.preventDefault()
    void startRename()
  } else if (event.key === 'Delete') {
    event.preventDefault()
    mode.value = 'confirm'
  } else {
    onMenuKey(event)
  }
}
</script>

<template>
  <PRowConfirm v-if="mode === 'confirm'" :message="`Delete ${attack.name} and its results?`" :height="30" @keep="refocus" @confirm="remove" />

  <input
    v-else-if="mode === 'rename'"
    ref="field"
    v-model="draft"
    class="p-intruder-item__rename"
    maxlength="200"
    aria-label="Attack name"
    @keydown.enter.prevent="rename"
    @keydown.esc.prevent="refocus"
    @blur="rename"
  />

  <ContextMenu v-else :modal="false">
    <ContextMenuTrigger as-child>
      <button
        ref="row"
        type="button"
        class="p-intruder-item"
        :class="{ 'is-active': intruder.activeId === attack.id }"
        :title="`${attack.name} · ${attack.status}`"
        @click="emit('pick', attack.id)"
        @keydown="onKey"
      >
        <span class="p-intruder-item__dot" :class="`is-${attack.status}`" />
        <span class="p-intruder-item__name">{{ attack.name }}</span>
        <span class="p-intruder-item__meta">{{ meta }}</span>
      </button>
    </ContextMenuTrigger>

    <PObjectMenu :items="items" :label="attack.name" @pick="run" />
  </ContextMenu>
</template>

<style scoped src="./intruder-item.css"></style>
