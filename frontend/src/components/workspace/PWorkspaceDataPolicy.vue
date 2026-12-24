<script setup lang="ts">
/**
 * The workspace's data policy, for this engagement only: how many days its
 * HTTP history is kept (annotated flows and finding evidence always
 * stay; empty follows the global retention), and whether its stored
 * file contents are overwritten before they are removed. Saving applies
 * the retention at once.
 */

import { ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { workspaceApi } from '@/api/resources'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const ui = useUiStore()
const workspace = useWorkspaceStore()

const days = ref<string>('')
const secure = ref<boolean>(false)
const saving = ref<boolean>(false)

watch(() => workspace.ready, async () => {
  const policy = await workspaceApi.dataPolicy().catch(() => ({ flow_days: null, secure_delete: false }))

  days.value = policy.flow_days ? String(policy.flow_days) : ''
  secure.value = policy.secure_delete
}, { immediate: true })

async function save(): Promise<void> {
  const value = Number(days.value)

  saving.value = true

  try {
    await workspaceApi.setDataPolicy({ flow_days: days.value.trim() && value >= 1 ? Math.round(value) : null, secure_delete: secure.value })
    ui.notify('Data policy saved')
  } catch (failure) {
    ui.fail(failure)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <section class="p-data-policy" aria-labelledby="p-data-policy-title">
    <h3 id="p-data-policy-title">Data policy</h3>
    <p>For this engagement only. Annotated requests and finding evidence are never removed by retention.</p>

    <label class="p-data-policy__row">
      <span>Keep HTTP history for</span>
      <input v-model="days" type="number" min="1" max="3650" placeholder="global" aria-label="Days to keep HTTP history" />
      <span>days</span>
    </label>

    <div class="p-data-policy__row">
      <PToggle v-model="secure" aria-label="Overwrite stored files before removing them" />
      <span>Overwrite stored files before removing them</span>
    </div>
    <small>On SSDs and copy-on-write file systems old blocks can survive overwriting; use disk encryption for those.</small>

    <PButton size="sm" variant="secondary" :disabled="saving" @click="save">Save</PButton>
  </section>
</template>

<style scoped>
.p-data-policy {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 10px;
}

.p-data-policy h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
}

.p-data-policy p,
.p-data-policy small {
  margin: 0;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-data-policy small {
  color: var(--fg-faint);
}

.p-data-policy__row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  color: var(--fg-muted);
}

.p-data-policy__row input {
  width: 80px;
  height: 28px;
  padding: 0 8px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font: inherit;
  font-size: 12.5px;
  color: var(--fg);
}
</style>
