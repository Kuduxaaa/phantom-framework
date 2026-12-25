<script setup lang="ts">
/**
 * Footer actions of the finding inspector: ask the agent, and the one
 * next step of the finding: mark it validated, then write its report.
 * For script injection, the menu opens the address in the research
 * browser to see the code run. Re-test (its request sent again), a new scan, mark reported and delete, confirmed in place, are in the ⋯ menu.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PAskAgent from '@/components/agent/PAskAgent.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import type { FindingInspectorState } from '@/composables/useFindingInspector'
import { driveApi } from '@/api/resources'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Finding } from '@/types'

interface Props {
  finding: Finding
  state:   FindingInspectorState
}

const props = defineProps<Props>()

const router = useRouter()

const validated = computed<boolean>(() => props.finding.status === 'VALIDATED')
const open = computed<boolean>(() => ['SUSPECTED', 'NEW', 'TRIAGING', 'REOPENED'].includes(props.finding.status))

const ui = useUiStore()
const workspace = useWorkspaceStore()
const proving = ref<boolean>(false)

const provable = computed<boolean>(() => props.finding.cwe_id === 'CWE-79' && /^https?:/.test(props.finding.affected_url))

async function prove(): Promise<void> {
  if (!workspace.ready || proving.value) {
    return
  }

  proving.value = true
  ui.notify('Opening it in the browser…')

  try {
    const proof = await driveApi.prove(props.finding.id)

    ui.notify(proof.proven ? `${proof.message}. The picture is with the finding.` : proof.message)
  } catch (error) {
    ui.fail(error)
  } finally {
    proving.value = false
  }
}

function write(): void {
  void router.push({ name: 'reports', query: { finding: String(props.finding.id) } })
}
</script>

<template>
  <footer class="p-finding-actions">
    <Transition name="p-finding-actions-swap" mode="out-in">
      <div v-if="state.confirmingDelete.value" key="confirm" class="p-finding-actions__row">
        <span class="p-finding-actions__confirm">Delete this finding and its evidence?</span>
        <PButton variant="ghost" :disabled="state.busy.value" @click="state.confirmingDelete.value = false">Keep</PButton>
        <button type="button" class="p-finding-actions__danger" :disabled="state.busy.value" @click="state.remove">Delete</button>
      </div>

      <div v-else key="actions" class="p-finding-actions__row">
        <PAskAgent kind="finding" :id="finding.id" :label="finding.title" />

        <span class="p-finding-actions__spacer" />

        <PMoreMenu>
          <DropdownMenuItem :disabled="state.retesting.value" @select="state.retest">Re-test</DropdownMenuItem>
          <DropdownMenuItem @select="state.rescan">Scan the target again…</DropdownMenuItem>
          <DropdownMenuItem v-if="provable" :disabled="proving" @select="prove">Prove it in the browser</DropdownMenuItem>
          <DropdownMenuItem v-if="!validated" @select="write">Write report…</DropdownMenuItem>
          <DropdownMenuItem v-if="finding.status !== 'REPORTED'" @select="state.patch({ status: 'REPORTED' }, 'Finding marked as reported')">Mark reported</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem variant="destructive" @select="state.confirmingDelete.value = true">Delete finding…</DropdownMenuItem>
        </PMoreMenu>

        <PButton v-if="validated" variant="primary" :disabled="state.busy.value" @click="write">Write report</PButton>
        <PButton v-else-if="open" variant="primary" :disabled="state.busy.value" title="Records that you checked it yourself. To send its request again, use Re-test." @click="state.patch({ status: 'VALIDATED' }, 'Finding validated')">Mark as validated</PButton>
      </div>
    </Transition>
  </footer>
</template>

<style scoped>
.p-finding-actions {
  flex-shrink: 0;
  padding: 12px 16px;
  box-shadow: inset 0 1px 0 var(--line);
}

.p-finding-actions__row {
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-finding-actions__spacer {
  flex: 1;
}

.p-finding-actions__confirm {
  flex: 1;
  font-size: 12.5px;
  color: var(--fg-subtle);
}

.p-finding-actions__danger {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  font-weight: 500;
  color: var(--on-solid);
  background: var(--danger-solid);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-finding-actions__danger:hover:not(:disabled) {
  background: var(--danger-solid-hover);
}

.p-finding-actions-swap-enter-active,
.p-finding-actions-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-finding-actions-swap-enter-from,
.p-finding-actions-swap-leave-to {
  opacity: 0;
  transform: translateY(4px);
}
</style>
