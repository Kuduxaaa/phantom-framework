<script setup lang="ts">
/**
 * The composer under a conversation: attached references as chips over
 * one rounded field that starts a single line tall and grows with the
 * draft (to 40% of the window; past one line the buttons move under it), with + on the left (upload files,
 * start a `[[` mention of a request, finding, note or target, or choose
 * whether it asks before changes) and, on the right, the model's name and
 * one round button: Send (Enter), which becomes Stop (Escape) while the agent works
 * and the field is empty; what is sent meanwhile redirects a model on its next step. Skills are not picked here: the agent finds
 * the ones that fit with `skill_suggest`. Sharing lives in the header's chips.
 * While approvals are bypassed an amber shield says so, and turns it off;
 * tools that are always allowed here have a quieter one. Both are icons
 * with the words in their tooltip, so the draft keeps the width.
 * Files dropped or pasted here upload into the workspace (`useChatFiles`).
 * The `hint` slot is one faint line under it, on the page only. The
 * draft lives in the composer store, so it follows the conversation between the Agent page and the panel.
 */

import { useResizeObserver } from '@vueuse/core'
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { activeLocale, t } from '@/i18n'
import { useAgentComposerStore } from '@/stores/agentComposer'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentRosterStore } from '@/stores/agentRoster'
import { useAgentWorkStore } from '@/stores/agentWork'
import { useChatFiles } from '@/composables/useChatFiles'
import { isProviderAgent } from '@/utils/agent/sharing'
import { toolLabel } from '@/utils/agent/toolNames'
import PAgentApprovalMode from './PAgentApprovalMode.vue'
import PAgentComposerEditor from './PAgentComposerEditor.vue'
import PAgentModelPick from './PAgentModelPick.vue'
import PAgentRefChip from './PAgentRefChip.vue'
import './agent-composer.css'

interface Props {
  running:   boolean
  agentName: string
  compact?:  boolean
}

const props = withDefaults(defineProps<Props>(), {
  compact: false,
})

const emit = defineEmits<{ submit: [text: string]; stop: [] }>()

const composer = useAgentComposerStore()
const conversations = useAgentConversationsStore()
const roster = useAgentRosterStore()
const work = useAgentWorkStore()
const { uploading, add } = useChatFiles()

const ONE_LINE = 34

const editor = ref<InstanceType<typeof PAgentComposerEditor> | null>(null)
const picker = ref<HTMLInputElement | null>(null)
const over = ref<boolean>(false)
const mentioning = ref<boolean>(false)

const text = computed<string>({
  get: () => composer.draft.text,
  set: (value) => composer.setText(value),
})

const agent = computed(() => roster.byId(conversations.agentId))
const provider = computed<boolean>(() => isProviderAgent(agent.value))
const bypass = computed<boolean>(() => (conversations.active ? conversations.active.bypass_approvals === true : conversations.draftBypass))
const standing = computed<string>(() => (provider.value && !bypass.value ? work.standing.map(toolLabel).join(', ') : ''))
const empty = computed<boolean>(() => !text.value.trim() && !composer.draft.refs.length)
const stoppable = computed<boolean>(() => props.running && empty.value)
const placeholder = computed<string>(() => (props.running && provider.value ? t('agent.composer.placeholderRun') : agent.value ? t('agent.composer.placeholder', { name: props.agentName }) : t('agent.composer.placeholderAny')))

function submit(): void {
  if (!empty.value && !uploading.value.length) {
    emit('submit', text.value)
  }
}

/**
 * Leave Bypass: ask before every change again.
 */
function ask(): void {
  if (conversations.active) {
    void conversations.update(conversations.active.id, { bypass_approvals: false })
  } else {
    conversations.draftBypass = false
  }
}

/**
 * Ask again for the tools this conversation always allows.
 */
async function askAgain(): Promise<void> {
  const id = conversations.activeId

  if (id !== null) {
    await conversations.update(id, { bypass_approvals: false })
    await work.loadStanding(id)
  }
}

function escape(): void {
  if (props.running) {
    emit('stop')
  }
}

function onDragOver(event: DragEvent): void {
  over.value = Boolean(event.dataTransfer?.types.includes('Files'))
}

function onDrop(event: DragEvent): void {
  over.value = false

  if (event.dataTransfer?.files.length) {
    event.preventDefault()
    void add([...event.dataTransfer.files])
  }
}

/**
 * Pasted files (a screenshot, a copied file) attach; pasted text stays
 * with the editor.
 */
function onPaste(event: ClipboardEvent): void {
  const files = [...(event.clipboardData?.files ?? [])]

  if (files.length && !event.clipboardData?.getData('text/plain')) {
    event.preventDefault()
    event.stopPropagation()
    void add(files)
  }
}

function picked(event: Event): void {
  const input = event.target as HTMLInputElement

  void add([...(input.files ?? [])])
  input.value = ''
}

/**
 * The menu hands focus to the editor once it has closed.
 */
function onMenuClosed(event: Event): void {
  if (mentioning.value) {
    event.preventDefault()
    mentioning.value = false
    editor.value?.mention()
  }
}

async function takeFocus(): Promise<void> {
  composer.focusSeen = composer.focusTick
  await nextTick()
  editor.value?.focus()
}

watch(() => composer.focusTick, takeFocus)

onMounted(() => {
  if (composer.focusTick > composer.focusSeen) {
    void takeFocus()
  }
})

/**
 * Past one line the draft gets the whole width with the buttons under
 * it, and keeps it until it is empty, so the layout never flips back and
 * forth while typing.
 */
const tall = ref<boolean>(false)

useResizeObserver(() => editor.value?.$el as HTMLElement | undefined, ([entry]) => {
  if (entry && entry.contentRect.height > ONE_LINE && text.value.trim()) {
    tall.value = true
  }
})

watch(text, (value) => {
  if (!value.trim()) {
    tall.value = false
  }
})

defineExpose({ focus: () => editor.value?.focus() })
</script>

<template>
  <div class="p-composer-wrap" :class="{ 'is-compact': compact }">
    <form class="p-composer" :class="{ 'is-over': over, 'is-tall': tall }" @submit.prevent="submit" @dragover.prevent="onDragOver" @dragleave.self="over = false" @drop="onDrop" @paste.capture="onPaste">
      <input ref="picker" type="file" multiple hidden @change="picked" />

      <div v-if="composer.draft.refs.length || uploading.length" class="p-composer__chips" :aria-label="t('agent.composer.attached')">
        <PAgentRefChip v-for="item in composer.draft.refs" :key="`${item.kind}:${item.id}`" :item="item" removable @remove="composer.detach(item)" />
        <span v-for="(name, index) in uploading" :key="`up-${index}`" class="p-composer__uploading" role="status">{{ t('agent.composer.uploading', { name }) }}</span>
      </div>

      <div class="p-composer__row">
        <DropdownMenu>
          <DropdownMenuTrigger as-child>
            <button type="button" class="p-composer__plus" :title="t('agent.composer.add')" :aria-label="t('agent.composer.add')">
              <PIcon name="plus" :size="16" />
            </button>
          </DropdownMenuTrigger>

          <DropdownMenuContent align="start" side="top" :side-offset="8" class="w-60" @close-auto-focus="onMenuClosed">
            <DropdownMenuItem @select="picker?.click()">
              <PIcon name="upload" :size="14" />
              {{ t('agent.composer.upload') }}
            </DropdownMenuItem>
            <DropdownMenuItem @select="mentioning = true">
              <PIcon name="search" :size="14" />
              {{ t('agent.composer.mention') }}
            </DropdownMenuItem>
            <template v-if="provider">
              <DropdownMenuSeparator />
              <PAgentApprovalMode />
            </template>
          </DropdownMenuContent>
        </DropdownMenu>

        <PAgentComposerEditor :key="`${composer.key}-${agentName}-${activeLocale()}`" ref="editor" v-model="text" class="p-composer__editor" :placeholder="placeholder" @submit="submit" @escape="escape" />

        <span class="p-composer__tools">
          <button v-if="provider && bypass" type="button" class="p-composer__bypass" :title="`${t('agent.mode.title')}: ${t('agent.mode.bypass')}. ${t('agent.mode.bypassHint')} ${t('agent.mode.bypassClick')}`" :aria-label="`${t('agent.mode.title')}: ${t('agent.mode.bypass')}. ${t('agent.mode.stopBypass')}`" @click="ask">
            <PIcon name="shield-off" :size="15" />
          </button>

          <button v-else-if="standing" type="button" class="p-composer__bypass is-standing" :title="`${t('agent.mode.allowedChip', { tools: standing })}. ${t('agent.mode.askAgain')}`" :aria-label="`${t('agent.mode.allowedChip', { tools: standing })}. ${t('agent.mode.askAgain')}`" @click="askAgain">
            <PIcon name="shield" :size="15" />
          </button>

          <PAgentModelPick />

          <button
            v-if="stoppable"
            type="button"
            class="p-composer__send is-stop"
            :title="t('agent.composer.stopTitle')"
            :aria-label="t('agent.composer.stop')"
            @click="emit('stop')"
          >
            <span class="p-composer__stop-square" aria-hidden="true" />
          </button>

          <button v-else type="submit" class="p-composer__send" :disabled="empty || uploading.length > 0" :title="t('agent.composer.sendTitle')" :aria-label="t('agent.composer.send')">
            <PIcon name="arrow-up" :size="15" :stroke-width="2.2" />
          </button>
        </span>
      </div>
    </form>

    <p v-if="$slots.hint && !compact" class="p-composer__hint"><slot name="hint" /></p>
  </div>
</template>
