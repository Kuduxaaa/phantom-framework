<script setup lang="ts">
/**
 * Actions of a target's page: re-scan, open, run scan, and deletion with
 * a second, explicit click in place.
 */

import { ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import type { Target } from '@/types'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'

interface Props {
  target:   Target
  canOpen:  boolean
  scanned:  boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{
  open:        []
  rescan:      []
  scan:        []
  checkSource: []
}>()

const targets = useTargetsStore()
const ui = useUiStore()

const confirming = ref<boolean>(false)
const deleting = ref<boolean>(false)

watch(() => props.target.id, () => {
  confirming.value = false
})

async function remove(): Promise<void> {
  const identifier = props.target.identifier

  deleting.value = true

  try {
    await targets.remove(props.target.id)
    ui.notify(`Target ${identifier} deleted`)
  } catch (error) {
    ui.fail(error)
  } finally {
    deleting.value = false
    confirming.value = false
  }
}
</script>

<template>
  <Transition name="p-target-hero-swap" mode="out-in">
    <div v-if="confirming" key="confirm" class="p-target-hero__actions">
      <span class="p-target-hero__warn">Deletes the target with its scans and findings.</span>
      <PButton variant="ghost" :disabled="deleting" @click="confirming = false">Cancel</PButton>
      <button type="button" class="p-target-hero__danger" :disabled="deleting" @click="remove">Delete target</button>
    </div>

    <div v-else key="actions" class="p-target-hero__actions">
      <PMoreMenu>
        <DropdownMenuItem v-if="scanned" @select="emit('rescan')">Re-scan</DropdownMenuItem>
        <DropdownMenuItem @select="emit('checkSource')">Check source code…</DropdownMenuItem>
        <DropdownMenuItem @select="confirming = true">Delete target…</DropdownMenuItem>
      </PMoreMenu>
      <PButton v-if="canOpen" variant="secondary" @click="emit('open')">
        <template #icon><PIcon name="external" :size="12" /></template>
        Open
      </PButton>
      <PButton variant="primary" @click="emit('scan')">
        <template #icon><PIcon name="scan" :size="12" /></template>
        Run scan
      </PButton>
    </div>
  </Transition>
</template>

<style scoped>
.p-target-hero__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-target-hero__warn {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-target-hero__danger {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--on-solid);
  background: var(--danger-solid);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-target-hero__danger:hover:not(:disabled) {
  background: var(--danger-solid-hover);
}

.p-target-hero-swap-enter-active,
.p-target-hero-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-target-hero-swap-enter-from,
.p-target-hero-swap-leave-to {
  opacity: 0;
  transform: translateX(6px);
}

@media (max-width: 639.98px) {
  .p-target-hero__actions {
    flex-flow: row-reverse wrap;
    justify-content: flex-end;
  }
}
</style>
