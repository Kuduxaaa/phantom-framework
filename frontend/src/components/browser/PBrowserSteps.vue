<script setup lang="ts">
/**
 * What was done in the browser, newest first. A step unfolds to its
 * picture, the requests it caused (each opens in History), dialogs and
 * console, and can be kept as evidence of a finding.
 */

import { computed, onBeforeUnmount, ref } from 'vue'
import { useRouter } from 'vue-router'
import type { BrowserStep } from '@/api/driveTypes'
import { driveApi } from '@/api/resources'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useFindingsStore } from '@/stores/findings'
import { useUiStore } from '@/stores/ui'
import { mainRequests, requestPath, stepTitle } from '@/utils/browserSteps'
import { fmtRel } from '@/utils/time'

interface Props {
  steps:   BrowserStep[]
}

const props = defineProps<Props>()

const router = useRouter()
const findings = useFindingsStore()
const ui = useUiStore()

const openId = ref<number | null>(null)
const picture = ref<string | null>(null)

const shown = computed(() => props.steps.map((step) => ({ step, title: stepTitle(step), requests: mainRequests(step) })))

function drop(): void {
  if (picture.value) {
    URL.revokeObjectURL(picture.value)
  }

  picture.value = null
}

async function toggle(step: BrowserStep): Promise<void> {
  drop()
  openId.value = openId.value === step.id ? null : step.id

  if (openId.value === null || !step.picture) {
    return
  }

  const blob = await driveApi.picture(step.id).catch(() => null)

  if (blob && openId.value === step.id) {
    picture.value = URL.createObjectURL(blob)
  }
}

function openFlow(id: number | undefined): void {
  if (id !== undefined) {
    void router.push({ path: '/proxy', query: { flow: String(id) } })
  }
}

async function keep(step: BrowserStep, findingId: number): Promise<void> {
  try {
    const kept = await driveApi.evidence(step.id, findingId)

    ui.notify(`Kept with the finding${kept.linked_flow_ids.length ? `, ${kept.linked_flow_ids.length} ${kept.linked_flow_ids.length === 1 ? 'request' : 'requests'} linked` : ''}`)
  } catch (error) {
    ui.fail(error)
  }
}

onBeforeUnmount(drop)
</script>

<template>
  <ol class="p-steps">
    <li v-for="{ step, title, requests } in shown" :key="step.id" :class="[`is-${step.status}`, { 'is-open': step.id === openId }]">
      <button type="button" class="p-steps__row" :aria-expanded="step.id === openId" @click="toggle(step)">
        <span class="p-steps__mark" />
        <span class="p-steps__text">
          <span class="p-steps__title">{{ title }}</span>
          <small>
            {{ step.actor === 'agent' ? step.agent_label ?? 'Agent' : 'You' }}<template v-if="step.session !== 'main'"> as {{ step.session }}</template>
            <template v-if="step.created_at"> · {{ fmtRel(new Date(step.created_at)) }}</template>
            <template v-if="step.status === 'held'"> · held back</template>
            <template v-if="step.status === 'failed'"> · did not work</template>
          </small>
        </span>
        <span v-if="step.proof" class="p-steps__proof">Code ran</span>
        <span v-else-if="requests.length" class="p-steps__count" :title="`${requests.length} requests`">{{ requests.length }}</span>
      </button>

      <div v-if="step.id === openId" class="p-steps__body">
        <p v-if="step.proof" class="p-steps__note">Code from the address ran and opened a dialog: “{{ step.proof }}”</p>
        <p v-else-if="step.note" class="p-steps__note">{{ step.note }}</p>
        <img v-if="picture" :src="picture" alt="The page after this step">
        <ul v-if="requests.length">
          <li v-for="(item, index) in requests" :key="index">
            <button type="button" :disabled="item.flow_id === undefined" :title="item.blocked ?? item.url" @click="openFlow(item.flow_id)">
              <b>{{ item.method }}</b><span>{{ requestPath(item, step.url) }}</span><em :class="{ 'is-bad': item.blocked || (item.status ?? 0) >= 400 }">{{ item.held ? 'held' : item.blocked ? 'stopped' : item.status ?? '—' }}</em>
            </button>
          </li>
        </ul>
        <p v-for="(line, index) in step.console.slice(0, 5)" :key="`c${index}`" class="p-steps__log">{{ line.text }}</p>
        <DropdownMenu v-if="findings.items.length && step.status === 'done'">
          <DropdownMenuTrigger as-child>
            <button type="button" class="p-steps__keep"><PIcon name="pin" :size="13" />Keep as evidence</button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" class="w-72">
            <DropdownMenuItem v-for="finding in findings.items.slice(0, 20)" :key="finding.id" @select="keep(step, finding.id)"><span class="p-steps__finding">{{ finding.title }}</span></DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </li>
  </ol>
</template>

<style scoped>
.p-steps,
.p-steps__body ul {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-steps > li {
  position: relative;
}

.p-steps > li:not(:last-child)::before {
  content: '';
  position: absolute;
  top: 26px;
  bottom: -10px;
  left: 11.5px;
  width: 1px;
  background: var(--line);
}

.p-steps__row {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  width: 100%;
  padding: 8px;
  border-radius: var(--r-2);
  text-align: left;
}

.p-steps__row:hover {
  background: var(--hover);
}

.p-steps__mark {
  position: relative;
  flex-shrink: 0;
  width: 8px;
  height: 8px;
  margin-top: 6px;
  border-radius: 50%;
  background: var(--fg-faint);
}

.is-held .p-steps__mark {
  background: var(--warn);
}

.is-failed .p-steps__mark {
  background: var(--err);
}

.p-steps__text {
  flex: 1;
  min-width: 0;
  display: grid;
  gap: 1px;
}

.p-steps__title {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-base);
}

.is-open .p-steps__title {
  white-space: normal;
  overflow-wrap: anywhere;
}

.p-steps__row small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-steps__count {
  font-size: var(--t-sm);
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-steps__proof {
  padding: 1px 8px;
  border-radius: var(--r-1);
  background: var(--hover);
  font-size: var(--t-sm);
  color: var(--err);
}

.p-steps__body {
  display: grid;
  gap: 10px;
  min-width: 0;
  padding: 2px 8px 14px 28px;
}

.p-steps__body > img {
  width: 100%;
  max-width: 560px;
  border-radius: var(--r-2);
  box-shadow: 0 0 0 1px var(--line);
}

.p-steps__note {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.5;
  overflow-wrap: anywhere;
  color: var(--fg-subtle);
}

.p-steps__body li button {
  display: flex;
  align-items: baseline;
  gap: 8px;
  width: 100%;
  padding: 4px 6px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  text-align: left;
}

.p-steps__body li button:hover:not(:disabled) {
  background: var(--hover);
}

.p-steps__body li b {
  flex-shrink: 0;
  font-weight: 500;
  color: var(--fg-faint);
}

.p-steps__body li span {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-steps__body li em {
  font-style: normal;
  font-variant-numeric: tabular-nums;
  color: var(--fg-subtle);
}

.p-steps__body li em.is-bad {
  color: var(--warn);
}

.p-steps__log {
  margin: 0;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  overflow-wrap: anywhere;
  color: var(--fg-faint);
}

.p-steps__keep {
  justify-self: start;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-steps__keep:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-steps__finding {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
