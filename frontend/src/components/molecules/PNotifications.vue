<script setup lang="ts">
/**
 * The sidebar's notifications: a bell with a dot while some are unread,
 * opening a list of what changed without the user looking (new findings and
 * regressions after scans, failed scans, scope changes of watched
 * programs, newly observed assets). Opening an item goes to its scan,
 * finding, program or assets in the right vault and marks it read.
 * Repeats within the hour show once with a count. Quiet hours (a pause,
 * or a daily window) are behind the moon in its head.
 */

import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PNotificationQuiet from './PNotificationQuiet.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import type { AppNotification } from '@/api/types'
import { useFindingsStore } from '@/stores/findings'
import { useNotificationsStore } from '@/stores/notifications'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { fmtRel } from '@/utils/time'

const store = useNotificationsStore()
const findings = useFindingsStore()
const scans = useScansStore()
const ui = useUiStore()
const vaults = useVaultsStore()
const router = useRouter()

const open = ref<boolean>(false)

watch(open, (value) => {
  if (value) store.load().catch(ui.fail)
})

const label = computed<string>(() => (store.unread ? `Notifications, ${store.unread} unread` : 'Notifications'))

/**
 * Go where the notification points, in its vault, and mark it read.
 */
async function go(item: AppNotification): Promise<void> {
  open.value = false

  if (item.vault_id !== null && item.vault_id !== vaults.activeId) vaults.setActive(item.vault_id)

  const url = new URL(item.link ?? '/', window.location.origin)
  const finding = Number(url.searchParams.get('finding'))
  const scan = Number(url.searchParams.get('scan'))

  if (finding) findings.inspect(finding)
  if (scan) scans.open(scan).catch(ui.fail)

  await router.push(url.pathname)
  await store.markRead([item.id]).catch(ui.fail)
}
</script>

<template>
  <Popover v-model:open="open">
    <PopoverTrigger as-child>
      <button type="button" class="p-bell" :aria-label="label" :title="label">
        <PIcon name="bell" :size="16" />
        <span v-if="store.unread" class="p-bell__count" aria-hidden="true" />
      </button>
    </PopoverTrigger>
    <PopoverContent side="top" align="start" :side-offset="8" class="p-notes">
      <header>
        <strong>Notifications</strong>
        <button v-if="store.unread" type="button" class="p-notes__tool" aria-label="Mark all read" title="Mark all read" @click="store.markRead().catch(ui.fail)"><PIcon name="check" :size="15" /></button>
        <PNotificationQuiet />
      </header>
      <p v-if="!store.items.length && !store.loading" class="p-notes__empty">You're all caught up.</p>
      <ul v-else>
        <li v-for="item in store.items" :key="item.id">
          <button type="button" class="p-notes__row" :class="{ 'is-unread': !item.read_at }" @click="go(item)">
            <span class="p-notes__text">
              <strong>{{ item.title }}<em v-if="item.count > 1"> ×{{ item.count }}</em></strong>
              <small v-if="item.body">{{ item.body }}</small>
            </span>
            <time :datetime="item.updated_at ?? undefined">{{ item.updated_at ? fmtRel(new Date(item.updated_at)) : '' }}</time>
            <span v-if="!item.read_at" class="p-notes__dot"><span class="sr-only">Unread</span></span>
          </button>
        </li>
      </ul>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-bell {
  position: relative;
  display: grid;
  place-items: center;
  width: 36px;
  height: 36px;
  border: 0;
  border-radius: var(--r-2);
  background: transparent;
  color: var(--fg-faint);
  cursor: pointer;
}

.p-bell:hover,
.p-bell[data-state='open'] {
  background: var(--hover);
  color: var(--fg);
}

.p-bell:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-bell__count {
  position: absolute;
  top: 8px;
  right: 8px;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--accent);
  box-shadow: 0 0 0 2px var(--bg);
}

:global(.p-notes) {
  display: flex;
  flex-direction: column;
  width: 340px;
  max-height: min(60vh, 480px);
  padding: 0;
  overflow: hidden;
  border-radius: var(--r-4);
}

.p-notes header {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 2px;
  padding: 10px 8px 6px 16px;
}

.p-notes header strong {
  flex: 1;
  font-size: 13.5px;
  font-weight: 500;
}

.p-notes__tool {
  width: 30px;
  height: 30px;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-notes__tool:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-notes__empty {
  margin: 0;
  padding: 18px 16px 28px;
  text-align: center;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-notes ul {
  margin: 0;
  padding: 0 6px 6px;
  overflow-y: auto;
  list-style: none;
}

.p-notes__row {
  display: flex;
  align-items: baseline;
  gap: 10px;
  width: 100%;
  padding: 9px 10px;
  border-radius: var(--r-2);
  text-align: left;
}

.p-notes__row:hover,
.p-notes__row:focus-visible {
  background: var(--hover);
}

.p-notes__text {
  flex: 1;
  min-width: 0;
}

.p-notes__row strong {
  display: block;
  font-size: 13px;
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-notes__row.is-unread strong {
  font-weight: 500;
  color: var(--fg);
}

.p-notes__row em {
  font-style: normal;
  color: var(--fg-faint);
}

.p-notes__row small {
  display: -webkit-box;
  margin-top: 2px;
  overflow: hidden;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
  font-size: 12px;
  line-height: 1.45;
  color: var(--fg-faint);
}

.p-notes__row time {
  flex-shrink: 0;
  font-size: 11.5px;
  color: var(--fg-faint);
}

.p-notes__dot {
  align-self: center;
  width: 7px;
  height: 7px;
  flex-shrink: 0;
  border-radius: 50%;
  background: var(--accent);
}

@media (max-width: 639.98px) {
  :global(.p-notes) {
    width: calc(100vw - 24px);
  }
}
</style>
