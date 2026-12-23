<script setup lang="ts">
/**
 * The rules no grant can override, as the backend lists them, and what
 * the grants decide instead. Folded under the permissions editor.
 */

import PFold from '@/components/molecules/PFold.vue'
import { t } from '@/i18n'
import { useConnectionsStore } from '@/stores/connections'
import './ai.css'

const connections = useConnectionsStore()
</script>

<template>
  <PFold class="p-ai-rules" :title="t('ai.rules.title')">
    <p>{{ t('ai.rules.text') }}</p>

    <ul>
      <li v-for="rule in connections.model?.hard_rules ?? []" :key="rule">{{ rule }}</li>
    </ul>
  </PFold>
</template>
