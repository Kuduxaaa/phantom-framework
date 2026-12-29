<script setup lang="ts">
/**
 * The agents, as cards: open one to change it, switch it off, or remove
 * it. The starters can be brought back.
 */

import { onMounted, ref } from 'vue'
import type { TeamAgent } from '@/api/teamTypes'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { useTeamStore } from '@/stores/team'
import { useUiStore } from '@/stores/ui'
import { DUTIES } from '@/utils/team'
import PTeamAgentEditor from './PTeamAgentEditor.vue'
import PTeamFace from './PTeamFace.vue'

const team = useTeamStore()
const ui = useUiStore()

const editing = ref<TeamAgent | null>(null)
const open = ref<boolean>(false)

function edit(agent: TeamAgent | null): void {
  editing.value = agent
  open.value = true
}

const label = (agent: TeamAgent): string => DUTIES.find((item) => item.value === agent.duty)?.label ?? agent.duty

async function act(work: () => Promise<void>): Promise<void> {
  try {
    await work()
  } catch (error) {
    ui.fail(error)
  }
}

const turn = (agent: TeamAgent, enabled: boolean): Promise<void> => {
  const { id, key: _key, ...input } = agent

  return act(() => team.save({ ...input, enabled }, id))
}

onMounted(() => void act(team.loadAgents))
</script>

<template>
  <section class="p-crew">
    <header>
      <p>Call one in a conversation with @. The agent you talk to can call them too.</p>
      <div>
        <PButton variant="secondary" size="md" @click="edit(null)"><template #icon><PIcon name="plus" :size="13" /></template>New agent</PButton>
        <PMoreMenu label="More">
          <DropdownMenuItem @select="act(team.restore)">Reset the starters</DropdownMenuItem>
        </PMoreMenu>
      </div>
    </header>

    <ul>
      <li v-for="agent in team.agents" :key="agent.id" :class="{ 'is-off': !agent.enabled }">
        <button type="button" class="p-crew__open" :aria-label="`Edit ${agent.name}`" @click="edit(agent)">
          <PTeamFace :icon="agent.icon" :size="42" />
          <span class="p-crew__name"><strong>{{ agent.name }}</strong><small>{{ agent.name === label(agent) ? (agent.access === 'test' ? 'Reads and tests' : 'Only reads') : label(agent) }}</small></span>
          <span class="p-crew__text">{{ agent.about || agent.prompt || DUTIES.find((item) => item.value === agent.duty)?.text }}</span>
        </button>
        <div class="p-crew__acts">
          <PToggle :model-value="agent.enabled" :aria-label="`${agent.name} is on`" @update:model-value="(value) => turn(agent, value)" />
          <PMoreMenu :label="`More for ${agent.name}`">
            <DropdownMenuItem @select="edit(agent)">Edit</DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem @select="act(() => team.dismiss(agent.id))">Delete</DropdownMenuItem>
          </PMoreMenu>
        </div>
      </li>
    </ul>

    <PTeamAgentEditor v-model:open="open" :agent="editing" />
  </section>
</template>

<style scoped>
.p-crew > header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 16px;
}

.p-crew > header p {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-crew > header div {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-crew ul {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(270px, 1fr));
  gap: 12px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-crew li {
  position: relative;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: background var(--dur-fast) var(--ease);
}

.p-crew li:hover {
  background: var(--hover);
}

.p-crew li.is-off .p-crew__open {
  opacity: 0.45;
}

.p-crew__open {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  align-items: center;
  align-content: start;
  gap: 14px 12px;
  width: 100%;
  height: 100%;
  min-height: 136px;
  padding: 16px;
  border-radius: var(--r-4);
  text-align: left;
}

.p-crew__name {
  display: grid;
  gap: 1px;
  padding-right: 76px;
}

.p-crew__name strong {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-lg);
  font-weight: 500;
}

.p-crew__name small {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-crew__text {
  grid-column: 1 / -1;
  display: -webkit-box;
  overflow: hidden;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-subtle);
}

.p-crew__acts {
  position: absolute;
  top: 20px;
  right: 12px;
  display: flex;
  align-items: center;
  gap: 4px;
}

@media (max-width: 560px) {
  .p-crew > header {
    flex-direction: column;
    align-items: flex-start;
  }
}
</style>
