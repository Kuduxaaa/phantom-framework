<script setup lang="ts">
/**
 * Asked before a scan with extra headers runs again: every header with
 * the value it had, to keep or change. An emptied one is left out.
 */

import { ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { headersOf, useScanRerun } from '@/composables/useScanRerun'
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
const error = ref<string>('')
const busy = ref<boolean>(false)

async function submit(): Promise<void> {
  if (busy.value) {
    return
  }

  busy.value = true
  error.value = ''

  try {
    await start(props.scan.id, Object.fromEntries(rows.value.map((row) => [row.name, row.value.trim()]).filter(([, value]) => value)))
    emit('update:open', false)
  } catch (failure) {
    error.value = failure instanceof Error ? failure.message : t('common.messages.somethingWrong')
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <PComposer :open="open" :title="t('scans.rerun.title')" :description="t('scans.rerun.text')" :error="error" @update:open="(value: boolean) => emit('update:open', value)">
    <PFormField v-for="row in rows" :key="row.name" :label="row.name">
      <PInput v-model="row.value" mono :aria-label="row.name" @keydown.enter.prevent="submit" />
    </PFormField>

    <template #footer>
      <PButton variant="ghost" @click="emit('update:open', false)">{{ t('scans.create.cancel') }}</PButton>
      <PButton variant="accent" :disabled="busy" @click="submit">{{ t('scans.rerun.start') }}</PButton>
    </template>
  </PComposer>
</template>
