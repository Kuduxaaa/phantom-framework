<script setup lang="ts">
/**
 * Target-type mark — a small icon for a web app, API, mobile app and so on.
 */
import { computed } from 'vue'
import PIcon from '../atoms/PIcon.vue'
import type { IconName } from '../icons/icon-paths'
import type { TargetType } from '@/types'

interface Props {
  type: TargetType
}

const props = defineProps<Props>()

const TYPE_ICON: Partial<Record<TargetType, IconName>> = {
  API:    'layers',
  MOBILE: 'target',
}

const icon = computed<IconName>(() => TYPE_ICON[props.type] ?? 'globe')
</script>

<template>
  <span class="p-target-type-glyph">
    <PIcon :name="icon" :size="15" />
  </span>
</template>

<style scoped>
.p-target-type-glyph {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  color: var(--fg-subtle);
}
</style>
