<script setup lang="ts">
/**
 * Top of the overview: what is being tested and the actions that start
 * research. Deleting the research asks for a second, explicit click in
 * place; an empty workspace takes its place.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import type { Vault } from '@/types'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

interface Props {
  vault: Vault
}

const props = defineProps<Props>()

const ui = useUiStore()
const vaults = useVaultsStore()
const targets = useTargetsStore()

const subject = computed<string>(() => {
  const name = targets.newest?.identifier

  return !name ? '' : targets.items.length > 1 ? `${name} and ${targets.items.length - 1} more` : name
})

const confirming = ref<boolean>(false)
const deleting = ref<boolean>(false)

watch(() => props.vault.id, () => {
  confirming.value = false
})

async function remove(): Promise<void> {
  deleting.value = true

  try {
    await vaults.remove(props.vault.id)
    ui.notify('All research deleted')
  } catch (error) {
    ui.fail(error)
  } finally {
    deleting.value = false
    confirming.value = false
  }
}
</script>

<template>
  <header class="p-vault-hero">
    <div class="p-vault-hero__identity">
      <div class="p-vault-hero__text">
        <h1>Overview</h1>
        <p v-if="subject">
          <span class="p-vault-hero__domain">{{ subject }}</span>
        </p>
      </div>
    </div>

    <div class="p-vault-hero__actions">
      <Transition name="p-vault-hero-swap" mode="out-in">
        <div v-if="confirming" key="confirm" class="p-vault-hero__confirm">
          <span>Deletes every target, scan, finding, capture and payload in it.</span>
          <PButton variant="ghost" :disabled="deleting" @click="confirming = false">Cancel</PButton>
          <button type="button" class="p-vault-hero__danger" :disabled="deleting" @click="remove">Delete everything</button>
        </div>

        <div v-else key="actions" class="p-vault-hero__buttons">
          <PMoreMenu>
            <DropdownMenuItem @select="confirming = true">Delete all research…</DropdownMenuItem>
          </PMoreMenu>
          <PButton variant="secondary" @click="ui.open('target')">
            <template #icon><PIcon name="plus" :size="12" /></template>
            Add target
          </PButton>
          <PButton variant="primary" @click="ui.open('scan')">
            <template #icon><PIcon name="scan" :size="12" /></template>
            New scan
          </PButton>
        </div>
      </Transition>
    </div>
  </header>
</template>

<style scoped>
.p-vault-hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  flex-wrap: wrap;
}

.p-vault-hero__identity {
  display: flex;
  align-items: center;
  gap: 14px;
  min-width: 0;
}

.p-vault-hero__text {
  min-width: 0;
}

.p-vault-hero__text h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: 24px;
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.25;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-vault-hero__text p {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 6px 0 0;
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-vault-hero__domain {
  font-family: var(--font-mono);
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-vault-hero__dot {
  width: 3px;
  height: 3px;
  border-radius: 50%;
  background: var(--fg-faint);
}

.p-vault-hero__text a {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--fg-muted);
  transition: color var(--dur-fast) var(--ease);
}

.p-vault-hero__text a:hover {
  color: var(--fg);
}

.p-vault-hero__buttons,
.p-vault-hero__confirm {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-vault-hero__confirm span {
  max-width: 260px;
  font-size: 12px;
  line-height: 1.45;
  color: var(--fg-subtle);
}

.p-vault-hero__danger {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  font-weight: 500;
  color: var(--on-solid);
  background: var(--danger-solid);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-vault-hero__danger:hover:not(:disabled) {
  background: var(--danger-solid-hover);
}

.p-vault-hero-swap-enter-active,
.p-vault-hero-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-vault-hero-swap-enter-from,
.p-vault-hero-swap-leave-to {
  opacity: 0;
  transform: translateX(6px);
}

@media (max-width: 639.98px) {
  .p-vault-hero {
    gap: 14px;
  }

  .p-vault-hero__identity {
    gap: 12px;
  }

  .p-vault-hero__text h1 {
    font-size: 22px;
  }

  .p-vault-hero__buttons {
    width: 100%;
  }

  .p-vault-hero__buttons > :last-child {
    margin-left: auto;
  }
}
</style>
