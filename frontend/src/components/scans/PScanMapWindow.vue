<script setup lang="ts">
/**
 * The map of one scan filling a window, kept current on its own. An idea
 * opens the research of the scan in a tab.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useScanResearch } from '@/composables/useScanResearch'
import { useScanSite } from '@/composables/useScanSite'
import { useScanTraffic } from '@/composables/useScanTraffic'
import { LIVE } from '@/composables/useScanView'
import type { ScanRecord } from '@/types'
import PScanMap from './PScanMap.vue'

interface Props {
  scan: ScanRecord
}

const props = defineProps<Props>()

const router = useRouter()

const picked = ref<string | null>(null)
const live = computed<boolean>(() => LIVE.includes(props.scan.status))

const traffic = useScanTraffic(() => props.scan)
const research = useScanResearch(() => props.scan)
const { tree, at } = useScanSite(() => traffic.data.value, () => research.data.value, () => live.value)

function openResearch(): void {
  window.open(router.resolve({ name: 'scans', params: { id: props.scan.id }, query: { tab: 'research' } }).href, '_blank', 'noopener')
}
</script>

<template>
  <PScanMap :scan-id="scan.id" :tree="tree" :research="research.data.value" :live="live" :at="at" :picked="picked" fill @pick="(key) => (picked = picked === key ? null : key)" @idea="openResearch" />
</template>
