<script setup lang="ts">
/**
 * The skills the agent loaded in the open conversation, as a small
 * header chip ("2 skills") shown only once one was loaded. It reads the
 * conversation's usage records from its vault's library when the
 * conversation opens and again as its messages arrive; the popover lists
 * each skill with the parts it received and their tokens, and a skill
 * opens on the Skills page. The chip is a hint: a failed read keeps
 * what it showed.
 */

import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { t, tn } from '@/i18n'
import { useAgentConversationsStore } from '@/stores/agentConversations'
import { useAgentMessagesStore } from '@/stores/agentMessages'
import { skillLibrary } from '@/utils/skills/library'
import { usedSkills, type UsedSkill } from '@/utils/skills/usage'

const REFRESH_MS = 800

const conversations = useAgentConversationsStore()
const messages = useAgentMessagesStore()
const router = useRouter()

const used = ref<UsedSkill[]>([])
const open = ref<boolean>(false)

let timer: ReturnType<typeof setTimeout> | undefined
let ticket = 0

const arrived = computed<number>(() => {
  const id = conversations.activeId

  return id === null ? 0 : (messages.byConversation[id]?.length ?? 0)
})

/**
 * Read the open conversation's usage; a newer read wins, a failed one keeps what is shown.
 */
async function load(): Promise<void> {
  const conversation = conversations.active
  const mine = ++ticket

  if (!conversation) {
    used.value = []

    return
  }

  const rows = await skillLibrary(conversation.vault_id).usage(conversation.id).catch(() => null)

  if (rows && mine === ticket) {
    used.value = usedSkills(rows)
  }
}

function later(): void {
  clearTimeout(timer)
  timer = setTimeout(() => void load(), REFRESH_MS)
}

/**
 * A part as the reader knows it: method, summary or a named section.
 */
function partLabel(part: string): string {
  if (part === 'core') {
    return t('agent.skillsUsed.core')
  }

  if (part === 'metadata') {
    return t('agent.skillsUsed.meta')
  }

  return t('agent.skillsUsed.section', { name: part.replace(/^section:/, '') })
}

function show(id: string): void {
  open.value = false
  void router.push({ path: '/skills', query: { skill: id } })
}

watch(() => conversations.activeId, () => {
  used.value = []
  void load()
}, { immediate: true })

watch(arrived, later)

onBeforeUnmount(() => clearTimeout(timer))
</script>

<template>
  <Popover v-if="used.length" v-model:open="open">
    <PopoverTrigger as-child>
      <button type="button" class="p-skills-used" :aria-label="tn('agent.skillsUsed.aria', used.length)">
        <PIcon name="skill" :size="12" />
        {{ tn('agent.skillsUsed.count', used.length) }}
      </button>
    </PopoverTrigger>

    <PopoverContent align="end" class="p-skills-used__pop w-80">
      <h3>{{ t('agent.skillsUsed.title') }}</h3>
      <ul>
        <li v-for="item in used" :key="item.id">
          <button type="button" class="p-skills-used__row" @click="show(item.id)">
            <span class="p-skills-used__id">{{ item.id }} <span>{{ item.version }}</span></span>
            <span class="p-skills-used__parts">{{ item.parts.map(partLabel).join(' · ') }} · {{ tn('agent.skillsUsed.tokens', item.tokens) }}</span>
          </button>
        </li>
      </ul>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-skills-used {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  flex-shrink: 0;
  height: 22px;
  padding: 0 8px;
  border-radius: var(--r-1);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: 11.5px;
  font-weight: 500;
  color: var(--fg-muted);
  white-space: nowrap;
}

.p-skills-used:hover {
  color: var(--fg);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-skills-used:focus-visible,
.p-skills-used__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-skills-used__pop h3 {
  margin: 6px 8px;
  font-size: 11px;
  font-weight: 500;
  color: var(--fg-faint);
}

.p-skills-used__pop ul {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  padding: 0 4px 4px;
  list-style: none;
}

.p-skills-used__row {
  display: flex;
  flex-direction: column;
  gap: 2px;
  width: 100%;
  padding: 6px 8px;
  border-radius: var(--r-1);
  text-align: left;
}

.p-skills-used__row:hover {
  background: var(--hover);
}

.p-skills-used__id {
  font-family: var(--font-sans);
  font-variant-numeric: tabular-nums;
  font-size: 12px;
  font-weight: 500;
  color: var(--fg);
  overflow-wrap: anywhere;
}

.p-skills-used__id span {
  font-weight: 400;
  color: var(--fg-faint);
}

.p-skills-used__parts {
  font-size: 11.5px;
  color: var(--fg-faint);
}
</style>
