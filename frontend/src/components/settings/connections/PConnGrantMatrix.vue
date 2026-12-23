<script setup lang="ts">
/**
 * Resource × action grant matrix, bound with `v-model`. Only actions that
 * apply to a resource can be switched; the rest show a dash. Each cell is
 * a checkbox button, so the matrix works from the keyboard. Every
 * granted cell looks the same; the destructive columns (delete,
 * execute) carry a small marker in their header instead of a louder
 * cell. The header sticks while the page scrolls; in a narrow column
 * the action columns tighten and their headers shorten.
 */

import type { Grants } from '@/api/connectionsTypes'
import { t } from '@/i18n'
import { ACTIONS, RESOURCE_LABELS, RESOURCES, actionLabel, allows, cellLabel, toggle } from '@/utils/connections/grants'

interface Props {
  applicable: Grants
  disabled?:  boolean
}

const props = withDefaults(defineProps<Props>(), { disabled: false })

const model = defineModel<Grants>({ required: true })

const DESTRUCTIVE = new Set<string>(['delete', 'execute'])

/**
 * Switch one action.
 */
function flip(resource: string, action: string): void {
  model.value = toggle(model.value, props.applicable, resource, action)
}
</script>

<template>
  <div class="p-grants" role="table" :aria-label="t('connections.grants.matrixLabel')">
    <div class="p-grants__row p-grants__row--head" role="row">
      <span class="p-grants__lead" role="columnheader">{{ t('connections.grants.resource') }}</span>
      <span v-for="action in ACTIONS" :key="action" role="columnheader" :class="{ 'is-destructive': DESTRUCTIVE.has(action) }" :title="DESTRUCTIVE.has(action) ? t('connections.grants.destructive') : undefined">
        <span class="p-grants__full">{{ actionLabel(action) }}</span><span class="p-grants__short" aria-hidden="true">{{ t(`connections.grants.short.${action}`) }}</span><i v-if="DESTRUCTIVE.has(action)" aria-hidden="true" /><span v-if="DESTRUCTIVE.has(action)" class="p-grants__sr"> {{ t('connections.grants.destructiveSr') }}</span>
      </span>
    </div>

    <div v-for="resource in RESOURCES" :key="resource" class="p-grants__row" role="row">
      <span class="p-grants__resource" role="rowheader">
        <strong>{{ RESOURCE_LABELS[resource].label }}</strong>
        <small>{{ RESOURCE_LABELS[resource].hint }}</small>
      </span>

      <span v-for="action in ACTIONS" :key="action" role="cell">
        <button
          v-if="applicable[resource]?.includes(action)"
          type="button"
          role="checkbox"
          class="p-grants__cell"
          :class="{ 'is-on': allows(model, resource, action) }"
          :aria-checked="allows(model, resource, action)"
          :aria-label="cellLabel(resource, action)"
          :title="cellLabel(resource, action)"
          :disabled="disabled"
          @click="flip(resource, action)"
        >
          <svg v-if="allows(model, resource, action)" viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 6.2 5 8.5l4.5-5" /></svg>
        </button>
        <span v-else class="p-grants__na" :aria-label="t('connections.grants.notApplicable')">–</span>
      </span>
    </div>
  </div>
</template>

<style scoped>
.p-grants {
  container-type: inline-size;
  display: flex;
  flex-direction: column;
  min-width: 0;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-grants__row {
  display: grid;
  grid-template-columns: minmax(140px, 1fr) repeat(6, minmax(52px, 64px));
  align-items: center;
  min-height: 44px;
  padding: 0 8px 0 16px;
  transition: background var(--dur-fast) var(--ease);
}

.p-grants__row + .p-grants__row {
  box-shadow: inset 0 1px 0 var(--line-soft);
}

.p-grants__row:not(.p-grants__row--head):hover {
  background: var(--hover);
}

.p-grants__row:last-child {
  border-radius: 0 0 var(--r-3) var(--r-3);
}

.p-grants__row > span:not(.p-grants__resource, .p-grants__lead) {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 4px;
}

.p-grants__row--head {
  position: sticky;
  top: 0;
  z-index: 1;
  min-height: 32px;
  border-radius: var(--r-3) var(--r-3) 0 0;
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line), inset 0 -1px 0 var(--line);
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-grants__row--head .is-destructive {
  color: var(--fg-subtle);
}

.p-grants__row--head .is-destructive i {
  flex-shrink: 0;
  width: 4px;
  height: 4px;
  border-radius: 50%;
  background: var(--accent);
}

.p-grants__short {
  display: none;
}

@container (max-width: 480px) {
  .p-grants__row {
    grid-template-columns: minmax(0, 1fr) repeat(6, 40px);
    padding: 0 4px 0 12px;
  }

  .p-grants__full {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
  }

  .p-grants__short {
    display: inline;
  }
}

.p-grants__sr {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
}

.p-grants__resource {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 8px 8px 8px 0;
  min-width: 0;
}

.p-grants__resource strong {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-grants__resource small {
  font-size: 11px;
  color: var(--fg-faint);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-grants__cell {
  width: 18px;
  height: 18px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 5px;
  box-shadow: inset 0 0 0 1px var(--line-strong);
  color: var(--fg);
  transition: background var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease);
}

.p-grants__cell:hover:not(:disabled) {
  box-shadow: inset 0 0 0 1px var(--fg-faint);
}

.p-grants__cell.is-on {
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--fg-faint);
}

.p-grants__cell svg {
  width: 11px;
  height: 11px;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.8;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.p-grants__cell:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}

.p-grants__na {
  color: var(--line-strong);
  font-size: 12px;
}
</style>
