<script setup lang="ts">
/**
 * The choices of a body download, shared by the download menu of the
 * message viewer and the ⋯ menu of a narrow viewer.
 *
 * Every download states what it contains: a copy with secrets masked, or
 * the bytes as captured. The export policy (Settings > Privacy) decides
 * what is offered, loaded when the choices open; the backend enforces it
 * either way.
 */

import { computed, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { useRedactionStore } from '@/stores/redaction'
import { downloadHref } from '@/utils/download'

interface Props {
  url: string
  canMask: boolean
}

const props = defineProps<Props>()

const redaction = useRedactionStore()
const router = useRouter()

const mode = computed(() => redaction.policy?.export.mode ?? 'redact')

onMounted(() => void redaction.ensure())

function save(reveal: boolean): void {
  const link = document.createElement('a')

  link.href = downloadHref(props.url, reveal)
  link.download = ''
  link.rel = 'noopener'
  link.click()
}
</script>

<template>
  <DropdownMenuLabel class="p-download__label">Download body</DropdownMenuLabel>

  <DropdownMenuItem :disabled="!canMask" @select="save(false)">
    <PIcon name="lock" :size="14" />
    Secrets masked
  </DropdownMenuItem>
  <DropdownMenuLabel v-if="!canMask" class="p-download__hint">
    Phantom could not decode this body for redaction.
  </DropdownMenuLabel>

  <DropdownMenuItem v-if="mode !== 'redact'" @select="save(true)">
    <PIcon name="eye" :size="14" />
    As captured
  </DropdownMenuItem>

  <template v-else>
    <DropdownMenuSeparator class="bg-hair" />
    <DropdownMenuItem class="p-download__hint" @select="router.push('/settings?section=privacy')">
      Exports always mask secrets. Change in Settings
    </DropdownMenuItem>
  </template>
</template>

<style scoped>
.p-download__label {
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg-faint);
}

.p-download__hint {
  font-size: var(--t-sm);
  line-height: 1.45;
  white-space: normal;
  color: var(--fg-faint);
}
</style>
