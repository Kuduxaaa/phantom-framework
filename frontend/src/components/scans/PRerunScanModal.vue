<script setup lang="ts">
/**
 * Asked before a scan with extra headers runs again: every header with
 * the value it had, to keep or change. An emptied one is left out. A menu
 * the scan found and did not open is offered too, on, with a page limit
 * that has room for its pages.
 */

import { ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { closedMenu, headersOf, roomFor, useScanRerun } from '@/composables/useScanRerun'
import { t } from '@/i18n'
import type { ScanRecord } from '@/types'

interface Props {
  open: boolean
  scan: ScanRecord
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const { start } = useScanRerun()

const rows = ref(Object.entries(headersOf(props.scan)).map(([name, value]) => ({ name, value })))
const menu = closedMenu(props.scan)
const openMenus = ref<boolean>(true)
const maxPages = ref<string>(String(roomFor(props.scan, menu)))
const error = ref<string>('')
const busy = ref<boolean>(false)

async function submit(): Promise<void> {
  if (busy.value) {
    return
  }

  busy.value = true
  error.value = ''

  try {
    const headers = Object.fromEntries(rows.value.map((row) => [row.name, row.value.trim()]).filter(([, value]) => value))

    await start(props.scan.id, {
      ...(rows.value.length ? { headers } : {}),
      ...(menu ? { menus: openMenus.value } : {}),
      ...(menu && openMenus.value ? { max_pages: Number(maxPages.value) } : {}),
    })
    emit('update:open', false)
  } catch (failure) {
    error.value = failure instanceof Error ? failure.message : t('common.messages.somethingWrong')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <PComposer :open="open" :title="t('scans.rerun.title')" :description="rows.length ? t('scans.rerun.text') : ''" :error="error" @update:open="(value: boolean) => emit('update:open', value)">
    <PFormField v-for="row in rows" :key="row.name" :label="row.name">
      <PInput v-model="row.value" mono :aria-label="row.name" @keydown.enter.prevent="submit" />
    </PFormField>

    <template v-if="menu">
      <label class="p-rerun-scan__menu">
        <PToggle v-model="openMenus" :aria-label="t('scans.rerun.menu')" />
        <span>{{ t('scans.rerun.menu') }}<small>{{ t('scans.rerun.menuHint', { path: menu.path, count: menu.choices }) }}</small></span>
      </label>
      <PFormField v-if="openMenus" :label="t('scans.rerun.maxPages')">
        <PInput v-model="maxPages" type="number" mono :aria-label="t('scans.rerun.maxPages')" @keydown.enter.prevent="submit" />
      </PFormField>
    </template>

    <template #footer>
      <PButton variant="ghost" @click="emit('update:open', false)">{{ t('scans.create.cancel') }}</PButton>
      <PButton variant="accent" :disabled="busy" @click="submit">{{ t('scans.rerun.start') }}</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-rerun-scan__menu {
  display: flex;
  align-items: flex-start;
  gap: 10px;
}

.p-rerun-scan__menu small {
  display: block;
  color: var(--fg-faint);
}
</style>
