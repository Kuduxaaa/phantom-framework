<script setup lang="ts">
/**
 * What a scan was asked to do, one line each: where it started, what it
 * ran and the limits it kept to. Settings left at "off" are not listed.
 */

import { computed } from 'vue'
import type { ScanRecord } from '@/types'
import { scanSetup } from '@/utils/scanView'

interface Props {
  scan: ScanRecord
}

const props = defineProps<Props>()

const lines = computed(() => scanSetup(props.scan))
</script>

<template>
  <section class="p-block">
    <header class="p-block__head"><h2>Setup</h2></header>
    <dl class="p-props">
      <div v-for="line in lines" :key="line.label">
        <dt>{{ line.label }}</dt>
        <dd>{{ line.value }}</dd>
      </div>
    </dl>
  </section>
</template>
