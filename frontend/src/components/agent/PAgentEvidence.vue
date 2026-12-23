<script setup lang="ts">
/**
 * The evidence line under a complete agent or model reply: how many of
 * the `[[kind:id]]` references it cites exist in the vault, and how many
 * do not (a fabricated id, or an object of another vault), so model
 * output never reads as an observation it is not. A long reply that
 * cites nothing says so above its text. The check runs on the backend
 * (`utils/agent/evidence.ts`); the result also labels the references in
 * the reply's text through `links`.
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { NoteLink } from '@/api/notesTypes'
import { t } from '@/i18n'
import { checkEvidence, cites, summary } from '@/utils/agent/evidence'

interface Props {
  vaultId:   number
  messageId: number
  text:      string
}

const props = defineProps<Props>()

const emit = defineEmits<{ links: [links: NoteLink[]] }>()

const LONG_REPLY = 280

const links = ref<NoteLink[] | null>(null)
const failed = ref<boolean>(false)

const counted = computed(() => summary(links.value ?? []))
const cited = computed<boolean>(() => cites(props.text))

watch(() => [props.vaultId, props.messageId, props.text] as const, async ([vaultId, messageId, text]) => {
  links.value = null
  failed.value = false

  if (!cites(text)) {
    return
  }

  try {
    links.value = await checkEvidence(vaultId, messageId, text)
    emit('links', links.value)
  } catch {
    failed.value = true
  }
}, { immediate: true })
</script>

<template>
  <p v-if="cited || text.length > LONG_REPLY" class="p-evidence" :class="{ 'is-none': !cited }" :aria-label="t('agent.evidence.label')" role="note">
    <template v-if="!cited">
      <span><PIcon name="shield" :size="13" />{{ t('agent.evidence.none') }}</span>
    </template>

    <template v-else-if="failed">
      <PIcon name="close" :size="12" />
      <span>{{ t('agent.evidence.failed') }}</span>
    </template>

    <template v-else-if="!links">
      <span>{{ t('agent.evidence.checking') }}</span>
    </template>

    <template v-else>
      <span v-if="counted.found" class="p-evidence__ok"><PIcon name="check" :size="12" />{{ t('agent.evidence.found', { count: counted.found }) }}</span>
      <span v-if="counted.missing" class="p-evidence__missing"><PIcon name="close" :size="12" />{{ t('agent.evidence.missing', { count: counted.missing }) }}</span>
    </template>
  </p>
</template>

<style scoped>
.p-evidence {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 14px;
  margin: 10px 0 0;
  font-size: 12px;
  line-height: 1.4;
  color: var(--fg-faint);
}

.p-evidence > :deep(svg),
.p-evidence span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.p-evidence.is-none {
  order: -1;
  margin: 0 0 10px;
  font-size: 13px;
  color: var(--warn-text, var(--warn));
}

.p-evidence__ok {
  color: var(--fg-muted);
}

.p-evidence__missing {
  color: var(--warn-text, var(--fg));
}
</style>
