<script setup lang="ts">
/**
 * Floating bar raised from the bottom while the listener address has
 * unsaved changes, with Discard and Save (Apply and restart when the
 * proxy is running).
 */

import PButton from '@/components/atoms/PButton.vue'
import { useProxyStore } from '@/stores/proxy'

interface Props {
  visible: boolean
  host:    string
  port:    number
  invalid: boolean
  saving:  boolean
}

defineProps<Props>()

const emit = defineEmits<{ save: []; discard: [] }>()

const proxy = useProxyStore()
</script>

<template>
  <Transition name="p-settings-savebar">
    <div v-if="visible" class="p-settings-savebar" role="region" aria-label="Unsaved changes">
      <span>
        Listen on <code>{{ host }}:{{ port }}</code>
      </span>
      <PButton variant="ghost" :disabled="saving" @click="emit('discard')">Discard</PButton>
      <PButton variant="accent" :disabled="invalid || saving" @click="emit('save')">
        {{ saving ? 'Applying…' : proxy.status?.running ? 'Apply and restart' : 'Save' }}
      </PButton>
    </div>
  </Transition>
</template>

<style scoped>
.p-settings-savebar {
  position: sticky;
  bottom: 18px;
  display: flex;
  align-items: center;
  gap: 10px;
  width: fit-content;
  margin: -96px auto 18px;
  padding: 8px 8px 8px 18px;
  border-radius: var(--r-full);
  background: var(--bar-glass);
  backdrop-filter: blur(16px) saturate(140%);
  -webkit-backdrop-filter: blur(16px) saturate(140%);
  box-shadow: var(--shadow-floating);
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-settings-savebar span {
  margin-right: 8px;
}

.p-settings-savebar code {
  font-family: var(--font-mono);
  color: var(--fg);
}

.p-settings-savebar-enter-active {
  transition:
    opacity 220ms var(--ease-out),
    transform 320ms cubic-bezier(0.34, 1.4, 0.64, 1);
}

.p-settings-savebar-leave-active {
  transition:
    opacity 140ms var(--ease),
    transform 140ms var(--ease);
}

.p-settings-savebar-enter-from,
.p-settings-savebar-leave-to {
  opacity: 0;
  transform: translateY(16px);
}
</style>
