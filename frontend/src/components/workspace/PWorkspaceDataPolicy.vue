<script setup lang="ts">
/**
 * The workspace's data policy, for this engagement only: how many days its
 * HTTP history is kept (annotated flows and finding evidence always
 * stay; empty follows the global retention), and whether its stored
 * file contents are overwritten before they are removed. The buttons
 * appear once something is changed; saving applies the retention at once.
 */

import { computed, ref, watch } from 'vue'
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
const kept = ref<{ days: string; secure: boolean }>({ days: '', secure: false })

const dirty = computed<boolean>(() => String(days.value) !== kept.value.days || secure.value !== kept.value.secure)

watch(() => workspace.ready, async () => {
  const policy = await workspaceApi.dataPolicy().catch(() => ({ flow_days: null, secure_delete: false }))

  days.value = policy.flow_days ? String(policy.flow_days) : ''
  secure.value = policy.secure_delete
  kept.value = { days: days.value, secure: secure.value }
}, { immediate: true })

/**
 * Go back to what is saved.
 */
function discard(): void {
  days.value = kept.value.days
  secure.value = kept.value.secure
}

async function save(): Promise<void> {
  const value = Number(days.value)
  const whole = value >= 1 ? Math.round(value) : null

  saving.value = true

  try {
    await workspaceApi.setDataPolicy({ flow_days: whole, secure_delete: secure.value })
    days.value = whole ? String(whole) : ''
    kept.value = { days: days.value, secure: secure.value }
    ui.notify('Data policy saved')
  } catch (failure) {
    ui.fail(failure)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <section class="p-block" aria-labelledby="p-data-policy-title">
    <header class="p-block__head"><h2 id="p-data-policy-title">Data policy</h2></header>

    <div class="p-group">
      <div class="p-group__row">
        <div class="p-group__text">
          <strong>Keep HTTP history for</strong>
          <small>Annotated requests and finding evidence are never removed.</small>
        </div>
        <label class="p-group__control">
          <input v-model="days" class="p-field p-data-policy__days" type="number" min="1" max="3650" placeholder="Default" aria-label="Days to keep HTTP history" />
          days
        </label>
      </div>

      <div class="p-group__row">
        <div class="p-group__text">
          <strong>Overwrite stored files before removing them</strong>
          <small>On SSDs and copy-on-write file systems old blocks can survive overwriting; use disk encryption for those.</small>
        </div>
        <PToggle v-model="secure" aria-label="Overwrite stored files before removing them" />
      </div>

      <div v-if="dirty || saving" class="p-group__foot">
        <PButton size="sm" variant="ghost" :disabled="saving" @click="discard">Discard</PButton>
        <PButton size="sm" variant="primary" :disabled="saving" @click="save">Save policy</PButton>
      </div>
    </div>
  </section>
</template>

<style scoped>
.p-data-policy__days {
  width: 96px;
  text-align: right;
}
</style>
