<script setup lang="ts">
/**
 * Top of a signature: name, severity, version, author and origin, the
 * active switch, and duplicate, delete (custom only, confirmed in place)
 * and new, with one line of where it comes from and what it did.
 */

import { computed } from 'vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import PButton from '@/components/atoms/PButton.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import type { SignatureTemplate } from '@/types'
import { counted } from '@/utils/scanView'

interface Props {
  template:    SignatureTemplate
  isUser:      boolean
  successRate: string
  toggling:    boolean
  duplicating: boolean
  deleting:    boolean
  canCopy:     boolean
}

const props = defineProps<Props>()

const confirming = defineModel<boolean>('confirming', { required: true })

const emit = defineEmits<{
  toggle:    [enabled: boolean]
  duplicate: []
  remove:    []
}>()

/**
 * Where it comes from and what it did so far, in one quiet line.
 */
const facts = computed<string>(() => {
  const { author, version, execution_count: runs, success_count: matched } = props.template

  return [
    props.isUser ? 'Custom' : 'Built in',
    author ? `by ${author}` : '',
    `v${version}`,
    runs ? `${counted(runs, 'run')}, ${matched ? `matched ${matched.toLocaleString()} (${props.successRate}%)` : 'never matched'}` : 'never run',
  ].filter(Boolean).join(' · ')
})
</script>

<template>
  <header class="p-sig-hero">
    <div class="p-sig-hero__top">
      <div class="p-sig-hero__text">
        <h1>{{ template.name }}</h1>
        <p :title="template.signature_id">
          <span class="p-sig-hero__sev" :style="{ '--sev': `var(--sev-${template.severity})` }">{{ template.severity }}</span>
          {{ facts }}
        </p>
      </div>

      <Transition name="p-sig-hero-swap" mode="out-in">
        <div v-if="confirming" key="confirm" class="p-sig-hero__actions">
          <span class="p-sig-hero__confirm">Delete this signature? Findings it produced are kept.</span>
          <PButton variant="ghost" :disabled="deleting" @click="confirming = false">Keep</PButton>
          <button type="button" class="p-sig-hero__danger" :disabled="deleting" @click="emit('remove')">Delete signature</button>
        </div>

        <div v-else key="actions" class="p-sig-hero__actions">
          <label class="p-sig-hero__active">
            <PToggle :model-value="template.is_active" :disabled="toggling" aria-label="Signature active" @update:model-value="(value: boolean) => emit('toggle', value)" />
            <span>{{ template.is_active ? 'Active' : 'Off' }}</span>
          </label>
          <PMoreMenu v-if="isUser || canCopy">
            <DropdownMenuItem :disabled="duplicating || !canCopy" @select="emit('duplicate')">Duplicate</DropdownMenuItem>
            <DropdownMenuItem v-if="isUser" @select="confirming = true">Delete signature…</DropdownMenuItem>
          </PMoreMenu>
        </div>
      </Transition>
    </div>

  </header>
</template>

<style scoped>
.p-sig-hero {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.p-sig-hero__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  flex-wrap: wrap;
}

.p-sig-hero__text {
  min-width: 0;
}

.p-sig-hero h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: var(--t-3xl);
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.15;
}

.p-sig-hero p {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  margin: 8px 0 0;
  font-size: var(--t-md);
  color: var(--fg-subtle);
}

.p-sig-hero__sev {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-weight: 500;
  text-transform: capitalize;
  color: var(--fg);
}

.p-sig-hero__sev::before {
  content: '';
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--sev);
}

.p-sig-hero__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-sig-hero__active {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-right: 6px;
  font-size: var(--t-base);
  color: var(--fg-muted);
  cursor: pointer;
}

.p-sig-hero__confirm {
  max-width: 260px;
  font-size: var(--t-sm);
  line-height: 1.45;
  color: var(--fg-subtle);
}

.p-sig-hero__danger {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--on-solid);
  background: var(--danger-solid);
}

.p-sig-hero-swap-enter-active,
.p-sig-hero-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-sig-hero-swap-enter-from,
.p-sig-hero-swap-leave-to {
  opacity: 0;
  transform: translateX(6px);
}
</style>
