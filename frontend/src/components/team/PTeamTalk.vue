<script setup lang="ts">
/**
 * What one agent said and did in its conversation: its words, and its
 * calls as short lines. Follows along while it works.
 */

import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import type { Message } from '@/api/bridgeTypes'
import { bridgeApi } from '@/api/resources'
import { realtime } from '@/api/realtime'
import PIcon from '@/components/atoms/PIcon.vue'
import PProseText from '@/components/molecules/PProseText.vue'
import { toolLabel } from '@/utils/agent/tools'
import { maskText } from '@/utils/secrets'

interface Props {
  conversationId: number | null
  error?:         string | null
}

const props = defineProps<Props>()

const rows = ref<Message[]>([])
const loaded = ref<boolean>(false)

let busy = false
let again = false

const shown = computed(() => rows.value.filter((row) => ['text', 'tool_call', 'error'].includes(row.type) && row.content.trim()).map((row) => {
  const [name = '', ...rest] = row.content.split(' ')

  return row.type === 'tool_call' ? { id: row.id, call: toolLabel(name), text: rest.join(' ').replace(/^\{\}$/, '') } : { id: row.id, call: null, text: row.content }
}))

async function load(): Promise<void> {
  const id = props.conversationId

  if (id === null) {
    return
  }

  if (busy) {
    again = true

    return
  }

  busy = true

  try {
    for (;;) {
      const page = await bridgeApi.messages(id, rows.value[rows.value.length - 1]?.seq ?? 0, 200)
      const done = page.items.filter((row) => !row.streaming)

      rows.value = [...rows.value, ...done]

      if (done.length < 200) {
        break
      }
    }
  } catch {
    return
  } finally {
    busy = false
    loaded.value = true

    if (again) {
      again = false
      void load()
    }
  }
}

const off = realtime.on('bridge.message', (event) => {
  const message = event.data?.message as Message | undefined

  if (message?.conversation_id === props.conversationId && !message?.streaming) {
    void load()
  }
})

onMounted(load)
onBeforeUnmount(off)
</script>

<template>
  <div class="p-talk">
    <template v-for="row in shown" :key="row.id">
      <p v-if="row.call" class="p-talk__call"><PIcon name="chevron-right" :size="11" /><strong>{{ row.call }}</strong><span>{{ maskText(row.text) }}</span></p>
      <PProseText v-else :text="row.text" />
    </template>
    <p v-if="loaded && !shown.length" class="p-talk__none">{{ error ?? 'Not a word yet.' }}</p>
  </div>
</template>

<style scoped>
.p-talk {
  display: grid;
  gap: 8px;
  min-width: 0;
  max-height: 460px;
  overflow: auto;
  font-size: 13.5px;
  line-height: 1.6;
}

.p-talk > * {
  min-width: 0;
}

.p-talk__call {
  display: flex;
  align-items: baseline;
  gap: 8px;
  margin: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-talk__call svg {
  flex-shrink: 0;
  align-self: center;
}

.p-talk__call strong {
  flex-shrink: 0;
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-talk__call span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: 11.5px;
}

.p-talk__none {
  margin: 0;
  color: var(--fg-faint);
}
</style>
