<script setup lang="ts">
/**
 * Another session for a scan under way: opened by the user, or by a scan
 * that was signed out and waits. What is pasted is a cookie, header lines
 * or a copied request; the scan goes on in it from its next request.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import { t } from '@/i18n'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import { parseSession } from '@/utils/scanForm'

interface Props {
  scanId: number
  lost:   string
}

const props = defineProps<Props>()

const emit = defineEmits<{ done: [] }>()

const scans = useScansStore()
const ui = useUiStore()

const text = ref<string>('')
const busy = ref<boolean>(false)

const headers = computed(() => parseSession(text.value))
const names = computed<string[]>(() => Object.keys(headers.value))

async function send(): Promise<void> {
  if (busy.value || !names.value.length) {
    return
  }

  busy.value = true

  try {
    await scans.setSession(props.scanId, headers.value)
    text.value = ''
    ui.notify(t('scans.session.changed'))
    emit('done')
  } catch (failure) {
    ui.fail(failure)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <form class="p-scan-session" :class="{ 'is-lost': lost }" @submit.prevent="send">
    <p :role="lost ? 'alert' : undefined">
      {{ lost ? t('scans.session.lost') : t('scans.session.text') }}
      <small v-if="lost">{{ lost }}</small>
    </p>
    <PTextarea v-model="text" :rows="2" mono placeholder="PHPSESSID=…; security=low" :aria-label="t('scans.session.field')" @keydown.ctrl.enter.prevent="send" @keydown.meta.enter.prevent="send" />
    <div>
      <small :class="{ 'is-wrong': text.trim() && !names.length }">{{ names.length ? t('scans.session.takes', { names: names.join(', ') }) : text.trim() ? t('scans.session.unread') : t('scans.session.hint') }}</small>
      <PButton v-if="!lost" variant="ghost" @click="emit('done')">{{ t('scans.session.close') }}</PButton>
      <PButton variant="primary" type="submit" :disabled="busy || !names.length">{{ lost ? t('scans.session.goOn') : t('scans.session.use') }}</PButton>
    </div>
  </form>
</template>

<style scoped>
.p-scan-session {
  display: grid;
  gap: 10px;
  max-width: 760px;
  padding: 14px 16px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-scan-session.is-lost {
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--warn) 45%, transparent);
}

.p-scan-session p {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.5;
}

.p-scan-session small {
  font-size: var(--t-base);
  color: var(--fg-subtle);
  overflow-wrap: anywhere;
}

.p-scan-session p small {
  display: block;
}

.p-scan-session small.is-wrong {
  color: var(--warn);
}

.p-scan-session > div {
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-scan-session > div small {
  flex: 1;
  min-width: 0;
}
</style>
