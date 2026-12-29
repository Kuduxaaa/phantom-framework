<script setup lang="ts">
/**
 * Send history of the active tab, in a popover: each send with its
 * outcome, size, time and when, its request line and what it changed since
 * the send before it, newest first, paged. Choosing a send shows its
 * exact request on the left (a send to another address than the tab has now
 * shows it whole) and its response on the right; a
 * note can be written on each send.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { useRepeaterHistory } from '@/composables/useRepeaterHistory'
import type { SendSummary } from '@/api/repeaterTypes'
import { formatBytes } from '@/utils/format'
import { fmtRel } from '@/utils/time'
import { changeText, otherSource, pathOf, sendOutcome, tabStatusClass } from '@/utils/repeater'

interface Props {
  count:  number
  target: string
}

defineProps<Props>()

const history = useRepeaterHistory()

const open = ref<boolean>(false)
const editing = ref<number | null>(null)

function opened(value: boolean): void {
  open.value = value

  if (value) {
    void history.load()
  }
}

function choose(send: SendSummary): void {
  open.value = false
  void history.open(send)
}

/**
 * Focus the note field as soon as it appears.
 */
function focusNote(element: unknown): void {
  ;(element as HTMLInputElement | null)?.focus()
}

function saveNote(send: SendSummary, value: string): void {
  if (editing.value !== send.id) {
    return
  }

  editing.value = null
  void history.note(send, value)
}
</script>

<template>
  <Popover :open="open" @update:open="opened">
    <PopoverTrigger as-child>
      <button type="button" class="p-repeater__icon is-wide" :disabled="!count" aria-label="Send history" title="Send history">
        <PIcon name="clock" :size="14" />
        <span>{{ count }}</span>
      </button>
    </PopoverTrigger>

    <PopoverContent align="end" :side-offset="6" class="w-[440px] max-w-[calc(100vw-24px)] p-0">
      <div class="p-sends">
        <span class="p-sends__label">Sends of this tab</span>

        <div v-if="history.loading.value && !history.sends.value.length" class="p-sends__empty">Loading…</div>

        <ol v-else class="p-sends__list">
          <li v-for="send in history.sends.value" :key="send.id" class="p-sends__row">
            <button type="button" class="p-sends__main" @click="choose(send)">
              <span class="p-sends__dot" :class="tabStatusClass(send)" />
              <span class="p-sends__outcome">{{ sendOutcome(send) }}</span>
              <span class="p-sends__meta">{{ send.response_size !== null ? formatBytes(send.response_size) : '—' }} · {{ send.duration_ms }} ms</span>
              <span class="p-sends__when">{{ fmtRel(new Date(send.sent_at)) }}</span>
              <span class="p-sends__path">{{ send.method }} {{ otherSource(send.url, target) ? send.url : pathOf(send.url) }}</span>
              <span class="p-sends__changes">{{ changeText(send) }}</span>
            </button>

            <input
              v-if="editing === send.id"
              :ref="focusNote"
              class="p-sends__note-input"
              :value="send.note ?? ''"
              maxlength="4000"
              placeholder="Note on this send"
              @keydown.enter="saveNote(send, ($event.target as HTMLInputElement).value)"
              @keydown.esc.stop="editing = null"
              @blur="saveNote(send, ($event.target as HTMLInputElement).value)"
            />
            <button v-else type="button" class="p-sends__note" @click="editing = send.id">{{ send.note ?? 'Add note' }}</button>
          </li>
        </ol>

        <button v-if="history.more.value !== null" type="button" class="p-sends__more" @click="history.load(true)">Load older sends</button>
      </div>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-sends {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px;
  max-height: 420px;
  overflow: auto;
}

.p-sends__label {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-sends__empty {
  padding: 8px 2px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-sends__list {
  display: grid;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-sends__row {
  display: flex;
  flex-direction: column;
  border-radius: var(--r-2);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-sends__row:hover {
  background: var(--hover);
}

.p-sends__main {
  display: grid;
  grid-template-columns: 8px 84px minmax(0, 1fr) auto;
  align-items: center;
  gap: 3px 10px;
  padding: 8px 8px 2px;
  text-align: left;
}

.p-sends__dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--fg-faint);
}

.p-sends__dot.is-2 { background: var(--ok); }
.p-sends__dot.is-3 { background: var(--fg-muted); }
.p-sends__dot.is-4 { background: var(--warn); }
.p-sends__dot.is-5,
.p-sends__dot.is-err { background: var(--err); }

.p-sends__outcome {
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-sends__path,
.p-sends__changes {
  grid-column: 2 / -1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-sm);
}

.p-sends__path {
  font-family: var(--font-mono);
  color: var(--fg-muted);
}

.p-sends__changes {
  color: var(--fg-subtle);
}

.p-sends__meta,
.p-sends__when {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-sends__note,
.p-sends__note-input {
  margin: 0 8px 8px 26px;
  padding: 2px 0;
  border: 0;
  outline: none;
  background: transparent;
  font-size: var(--t-sm);
  text-align: left;
  color: var(--fg-subtle);
}

.p-sends__note:hover {
  color: var(--fg);
}

.p-sends__note-input {
  padding: 3px 6px;
  border-radius: var(--r-1);
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
  color: var(--fg);
}

.p-sends__more {
  align-self: flex-start;
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
}
</style>

<style scoped src="./repeater-icon.css"></style>
