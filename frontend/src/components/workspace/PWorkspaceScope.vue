<script setup lang="ts">
/**
 * The workspace's scope as typed entries, editable in place: inclusions and
 * exclusions with their kind, bounty eligibility, dates and the program's
 * wording. Every change is saved on the backend at once, which recomputes
 * the scope in effect (exclusions win; URL entries cover only their path;
 * app and other entries authorise no traffic) and bumps the policy
 * version. The switch turns the whole scope on or off: off, the rules
 * are kept and nothing is refused; on, only what they list may be
 * tested, so an empty one refuses everything. Follows changes made
 * elsewhere live. Until the entries are read it says so, never that
 * there are none.
 */

import { computed, onBeforeUnmount, ref } from 'vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PScopeList from './PScopeList.vue'
import { realtime } from '@/api/realtime'
import { scopeApi } from '@/api/resources'
import type { ScopeEntry, ScopeEntryInput } from '@/api/types'
import type { Workspace } from '@/types'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

interface Props {
  workspace: Workspace
}

const props = defineProps<Props>()

const ui = useUiStore()
const store = useWorkspaceStore()

const entries = ref<ScopeEntry[]>([])
const loaded = ref<boolean>(false)
const saving = ref<boolean>(false)

const included = computed<ScopeEntry[]>(() => entries.value.filter((entry) => entry.effect === 'include'))
const excluded = computed<ScopeEntry[]>(() => entries.value.filter((entry) => entry.effect === 'exclude'))

async function load(): Promise<void> {
  try {
    entries.value = await scopeApi.list()
    loaded.value = true
  } catch (error) {
    ui.fail(error)
  }
}

async function saved(work: () => Promise<unknown>, message: string): Promise<void> {
  saving.value = true

  try {
    await work()
    ui.notify(message)
    await Promise.all([load(), store.refresh()])
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

function add(entry: ScopeEntryInput): void {
  void saved(() => scopeApi.add(entry), entry.effect === 'include' ? t('workspace.scope.added', { value: entry.value }) : t('workspace.scope.excluded', { value: entry.value }))
}

function change(entry: ScopeEntry, changes: Partial<ScopeEntryInput>): void {
  void saved(() => scopeApi.update(entry.id, changes), t('workspace.scope.changed', { value: entry.value }))
}

function remove(entry: ScopeEntry): void {
  void saved(() => scopeApi.remove(entry.id), t('workspace.scope.removed', { value: entry.value }))
}

const state = computed<'off' | 'loading' | 'empty' | 'on'>(() => (!props.workspace.scope_enabled ? 'off' : !loaded.value ? 'loading' : included.value.some((entry) => entry.in_effect && entry.kind !== 'app' && entry.kind !== 'other') ? 'on' : 'empty'))

function toggle(enabled: boolean): void {
  void saved(() => store.update({ scope_enabled: enabled }), t(enabled ? 'workspace.scope.turnedOn' : 'workspace.scope.turnedOff'))
}

const stops = [
  realtime.on('workspace.updated', () => {
    if (!saving.value) {
      void load()
    }
  }),
  realtime.on('scope.expired', () => void load()),
]

void load()

onBeforeUnmount(() => stops.forEach((stop) => stop()))
</script>

<template>
  <section class="p-workspace-scope">
    <div class="p-group">
      <div class="p-group__row">
        <div class="p-group__text">
          <strong>{{ t('workspace.scope.switch') }}</strong>
          <small :class="{ 'is-empty': state === 'empty' }">{{ t(`workspace.scope.state.${state}`) }}</small>
        </div>
        <PToggle :model-value="workspace.scope_enabled" :disabled="saving" :aria-label="t('workspace.scope.switch')" @update:model-value="toggle" />
      </div>
    </div>

    <div v-if="loaded" class="p-workspace-scope__lists" :class="{ 'is-off': state === 'off' }">
      <PScopeList
        :title="t('workspace.scope.inScope')"
        tone="in"
        :entries="included"
        placeholder="*.example.com"
        :busy="saving"
        @add="add"
        @change="change"
        @remove="remove"
      />

      <PScopeList
        :title="t('workspace.scope.outOfScope')"
        tone="out"
        :entries="excluded"
        placeholder="admin.example.com"
        :busy="saving"
        @add="add"
        @change="change"
        @remove="remove"
      />
    </div>
  </section>
</template>

<style scoped>
.p-workspace-scope {
  display: flex;
  flex-direction: column;
  gap: 32px;
}

.p-workspace-scope small.is-empty {
  color: var(--warn);
}

.p-workspace-scope__lists {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  align-items: start;
  gap: 32px 24px;
  transition: opacity var(--dur) var(--ease);
}

.p-workspace-scope__lists.is-off {
  opacity: 0.6;
}

.p-workspace-scope__lists.is-off:focus-within,
.p-workspace-scope__lists.is-off:hover {
  opacity: 1;
}

@media (max-width: 899.98px) {
  .p-workspace-scope__lists {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
