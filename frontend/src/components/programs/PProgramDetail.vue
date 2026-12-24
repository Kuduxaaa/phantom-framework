<script setup lang="ts">
/**
 * One program: what it says about itself, its scope and its rules. "Use
 * this scope" puts the scope to work here and turns it on; the program
 * the workspace follows can be let go again. A wider scope found later
 * waits for a click, a narrower one is applied by the backend at once.
 */

import { computed, ref, watch } from 'vue'
import type { BountyProgramDetail, ScopeSnapshot } from '@/api/bountyTypes'
import { bountyApi } from '@/api/resources'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { useBountyStore } from '@/stores/bounty'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { platformLabel, programLine } from '@/utils/bounty'
import { parseMarkdown } from '@/utils/notes/markdown'
import { fmtRel } from '@/utils/time'
import PProgramPicture from './PProgramPicture.vue'

const props = defineProps<{ programId: number | null }>()

const emit = defineEmits<{ close: [] }>()

const bounty = useBountyStore()
const vaults = useVaultsStore()
const ui = useUiStore()

const program = ref<BountyProgramDetail | null>(null)
const latest = ref<ScopeSnapshot | null>(null)
const working = ref<string>('')

const links = new Map()

const used = computed<boolean>(() => program.value !== null && program.value.vault_id !== null && program.value.vault_id === vaults.activeId)
const waiting = computed<boolean>(() => used.value && Boolean(latest.value?.widened) && latest.value?.adopted_at === null)
const inside = computed(() => latest.value?.items.filter((item) => item.in_scope) ?? [])
const outside = computed(() => latest.value?.items.filter((item) => !item.in_scope) ?? [])
const policy = computed(() => parseMarkdown(program.value?.policy ?? ''))

/**
 * The program with its newest scope, asked from the platform when it was
 * never read; an answer for a program that was closed meanwhile is
 * dropped.
 */
async function load(id: number): Promise<void> {
  const [detail, snapshots] = await Promise.all([bountyApi.program(id), bountyApi.snapshots(id)])

  if (props.programId !== id) {
    return
  }

  program.value = detail
  latest.value = snapshots[0] ?? null
}

async function act(name: string, work: () => Promise<unknown>, message?: string): Promise<void> {
  const id = props.programId

  if (id === null || working.value) {
    return
  }

  working.value = name

  try {
    await work()
    await load(id)

    if (message) {
      ui.notify(message)
    }
  } catch (error) {
    ui.fail(error)
  } finally {
    working.value = ''
  }
}

const refresh = (): Promise<void> => act('refresh', () => bountyApi.refresh(props.programId!))

const use = (): Promise<void> => act('use', async () => {
  await bountyApi.useProgram(props.programId!, vaults.activeId!)
  await Promise.all([vaults.load(), bounty.search()])
}, 'Scope is on and follows this program')

const leave = (): Promise<void> => act('leave', async () => {
  await bountyApi.leaveProgram(props.programId!)
  await Promise.all([vaults.load(), bounty.search()])
}, 'Its rules are gone. Scope is still on.')

const adopt = (): Promise<void> => act('adopt', async () => {
  await bountyApi.adopt(props.programId!, latest.value!.id)
  await vaults.load()
}, 'The new scope is in use')

watch(() => props.programId, async (id) => {
  program.value = null
  latest.value = null

  if (id === null) {
    return
  }

  try {
    await load(id)

    if (props.programId === id && latest.value === null) {
      await refresh()
    }
  } catch (error) {
    ui.fail(error)
    emit('close')
  }
}, { immediate: true })
</script>

<template>
  <PComposer :open="programId !== null" size="lg" :title="program?.name ?? 'Program'" :description="program ? [platformLabel(program.provider), programLine(program)].filter(Boolean).join(' · ') : undefined" @update:open="(value) => !value && emit('close')">
    <template v-if="program" #icon><PProgramPicture :program="program" :size="40" /></template>
    <template v-if="program" #actions>
      <a class="p-program__out" :href="program.url" target="_blank" rel="noopener noreferrer" :aria-label="`Open on ${platformLabel(program.provider)}`" :title="`Open on ${platformLabel(program.provider)}`"><PIcon name="external" :size="15" /></a>
    </template>

    <div class="p-program" :aria-busy="program === null || Boolean(working)">
      <p v-if="program && !program.listed" class="p-program__note">Your account no longer lists this program.</p>

      <div v-if="waiting" class="p-program__note is-new">
        <span>The program added to its scope. Have a look below, then take it in.</span>
        <PButton variant="secondary" :disabled="Boolean(working)" @click="adopt">Use the new scope</PButton>
      </div>

      <section v-if="latest">
        <header>
          <h3>Scope</h3>
          <button type="button" :disabled="Boolean(working)" @click="refresh">{{ working === 'refresh' ? 'Reading…' : latest.fetched_at ? `Read ${fmtRel(new Date(latest.fetched_at))}` : 'Read again' }}<PIcon name="refresh" :size="12" /></button>
        </header>
        <ul>
          <li v-for="item in inside" :key="item.provider_id"><code>{{ item.identifier }}</code><small>{{ item.bounty === false ? 'No bounty' : item.max_severity ? `Up to ${item.max_severity}` : '' }}</small><p v-if="item.instruction">{{ item.instruction }}</p></li>
        </ul>
        <p v-if="!inside.length" class="p-program__none">The platform lists nothing in scope.</p>

        <template v-if="outside.length">
          <h4>Off limits</h4>
          <ul class="is-out"><li v-for="item in outside" :key="item.provider_id"><code>{{ item.identifier }}</code><p v-if="item.instruction">{{ item.instruction }}</p></li></ul>
        </template>
      </section>
      <p v-else class="p-program__none">{{ working === 'refresh' || program === null ? 'Reading the scope…' : 'The scope could not be read.' }}</p>

      <section v-if="policy.length">
        <header><h3>Rules</h3></header>
        <div class="p-program__policy"><PNoteMarkdown :blocks="policy" :reveal="false" :links="links" readonly /></div>
      </section>
    </div>

    <template #footer>
      <p class="p-program__terms">{{ used ? 'This is the scope you work in.' : 'Turns scope on. Read the rules first.' }}</p>
      <PButton v-if="used" variant="secondary" size="md" :disabled="Boolean(working)" @click="leave">Stop using it</PButton>
      <PButton v-else variant="primary" size="md" :disabled="!inside.length || vaults.activeId === null || Boolean(working)" @click="use">Use this scope</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-program {
  display: flex;
  flex-direction: column;
  gap: 28px;
}

.p-program header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 6px;
}

.p-program h3,
.p-program h4 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
}

.p-program h4 {
  margin: 20px 0 6px;
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-program header button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-program header button:hover {
  color: var(--fg);
}

.p-program ul {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-program section > ul > li {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 2px 16px;
  padding: 10px 0;
  border-top: 1px solid var(--line-soft);
}

.p-program section > ul > li:first-child {
  border-top: 0;
}

.p-program code {
  overflow-wrap: anywhere;
  font-family: var(--font-mono);
  font-size: 13px;
}

.p-program .is-out code {
  color: var(--fg-subtle);
}

.p-program li small {
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-program section > ul > li > p {
  grid-column: 1 / -1;
  margin: 2px 0 0;
  white-space: pre-line;
  overflow-wrap: anywhere;
  font-size: 13px;
  line-height: 1.5;
  color: var(--fg-subtle);
}

.p-program__policy {
  overflow-wrap: anywhere;
  font-size: 13.5px;
  line-height: 1.6;
  color: var(--fg-muted);
}

.p-program__policy :deep(.p-md__heading) {
  margin: 14px 0 4px;
  font-size: 13.5px;
  font-weight: 500;
  letter-spacing: 0;
  color: var(--fg);
}

.p-program__policy :deep(> :first-child) {
  margin-top: 0;
}

.p-program__none,
.p-program__note {
  margin: 0;
  font-size: 13.5px;
  color: var(--fg-subtle);
}

.p-program__note.is-new {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--hover);
  color: var(--fg);
}

.p-program__out {
  display: grid;
  place-items: center;
  width: 30px;
  height: 30px;
  border-radius: var(--r-2);
  color: var(--fg-subtle);
}

.p-program__out:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-program__terms {
  flex: 1;
  margin: 0;
  font-size: 13px;
  color: var(--fg-faint);
}
</style>
