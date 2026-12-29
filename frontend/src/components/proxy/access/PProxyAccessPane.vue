<script setup lang="ts">
/**
 * Access check, the proxy tool. A selection from History (or Repeater's
 * last send) opens the setup screen; a check that has run shows its
 * matrix — requests down, accounts across — with the rows that reached
 * another account's data first. A cell opens both answers side by side.
 *
 * Without a choice the newest check is shown. Checks come from a History selection or filter, a request's menu, or
 * start empty here with the hint to select some requests.
 */

import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import PAccessSetup from './PAccessSetup.vue'
import PAccessMatrix from './PAccessMatrix.vue'
import PAccessCellSheet from './PAccessCellSheet.vue'
import type { AccessAccount, AccessRow } from '@/api/accessTypes'
import { useAccessStore } from '@/stores/access'
import { useWorkspaceStore } from '@/stores/workspace'
import { SCOPE_PATH } from '@/utils/navItems'

const emit = defineEmits<{ compared: [] }>()

const access = useAccessStore()
const workspace = useWorkspaceStore()
const router = useRouter()

const hint = computed(() =>
  workspace.current?.scope_enabled
    ? "Pick one request or many in History, then choose Access check. Phantom sends each as every saved account and signed out, and shows who got the owner's data. Every request stays inside your scope and its rate limits."
    : "Pick one request or many in History, then choose Access check. Phantom sends each as every saved account and signed out, and shows who got the owner's data. Scope is off, so requests can reach any host. Rate limits still apply.",
)

const check = computed(() => access.current)
const openCell = ref<{ row: AccessRow; account: AccessAccount } | null>(null)

const progress = computed<string>(() => {
  const current = check.value

  if (!current || current.status !== 'running') {
    return ''
  }

  return `Checking ${current.sent} of ${current.total}…`
})

watch(() => access.activeId, (id) => {
  openCell.value = null

  if (id !== null && access.current?.id !== id) {
    void access.open(id)
  }
}, { immediate: true })

watch(() => [access.checks, access.pending, access.activeId] as const, () => {
  const newest = access.checks[0]

  if (access.activeId === null && !access.pending && newest) {
    void access.open(newest.id)
  }
}, { immediate: true })

function showCell(row: AccessRow, account: AccessAccount): void {
  openCell.value = { row, account }
}

async function finding(row: AccessRow, account: AccessAccount | null): Promise<void> {
  await access.recordFinding(row, account?.key ?? null)
}

function expected(row: AccessRow, value: boolean): void {
  void access.setExpected(row, value)
}
</script>

<template>
  <div class="p-access">
    <template v-if="access.pending">
      <PAccessSetup />
    </template>

    <template v-else-if="check">
      <header class="p-access__bar">
        <div class="p-access__title">
          <h2>{{ check.name }}</h2>
          <span v-if="progress" class="p-access__progress">{{ progress }}</span>
          <span v-else-if="check.status !== 'completed'" class="p-access__status">{{ check.status }}</span>
        </div>

        <div class="p-access__actions">
          <PButton v-if="check.status === 'running'" variant="secondary" @click="access.cancel(check.id)">Stop</PButton>
          <PButton v-else variant="secondary" @click="access.rerun(check.id)">
            <template #icon><PIcon name="refresh" :size="12" /></template>
            Run again
          </PButton>
          <PMoreMenu label="Check actions">
            <DropdownMenuItem @select="access.remove(check.id)">Delete check</DropdownMenuItem>
          </PMoreMenu>
        </div>
      </header>

      <div class="p-access__body">
        <PAccessMatrix :check="check" @cell="showCell" @finding="finding" @expected="expected" />

        <PAccessCellSheet
          v-if="openCell"
          :row="openCell.row"
          :account="openCell.account"
          @close="openCell = null"
          @compared="emit('compared')"
        />
      </div>
    </template>

    <PEmptyTorii
      v-else
      title="Access check"
      :hint="hint"
    >
      <template v-if="!workspace.current?.scope_enabled" #action>
        <PButton variant="ghost" @click="router.push(SCOPE_PATH)">Set scope</PButton>
      </template>
    </PEmptyTorii>
  </div>
</template>

<style scoped>
.p-access {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-access__bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 16px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-access__title {
  display: flex;
  align-items: baseline;
  gap: 10px;
  min-width: 0;
}

.p-access__title h2 {
  font-size: var(--t-md);
  font-weight: 600;
  color: var(--fg);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-access__progress {
  font-size: var(--t-sm);
  color: var(--accent);
}

.p-access__status {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-access__actions {
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-access__body {
  flex: 1;
  min-height: 0;
  display: flex;
}
</style>
