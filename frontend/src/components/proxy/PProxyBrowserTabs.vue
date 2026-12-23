<script setup lang="ts">
/**
 * The open tabs of the vault's research browser, inside the Browser
 * menu. Each tab shows its title and host and, when the proxy captured
 * the page, opens that request in History. Its submenu takes a
 * screenshot into the vault's files, or keeps it as evidence of a
 * finding: the screenshot is attached to the finding and the page's
 * captured request linked to it.
 */

import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
} from '@/components/ui/dropdown-menu'
import { browserApi } from '@/api/resources'
import type { BrowserPage } from '@/api/browserTypes'
import { useFindingsStore } from '@/stores/findings'
import { useUiStore } from '@/stores/ui'

const MAX_FINDINGS = 12

const props = defineProps<{ vaultId: number }>()

const router = useRouter()
const ui = useUiStore()
const findings = useFindingsStore()

const pages = ref<BrowserPage[]>([])
const loading = ref<boolean>(true)
const busy = ref<boolean>(false)

function host(url: string): string {
  try {
    return new URL(url).host || url
  } catch {
    return url
  }
}

async function load(): Promise<void> {
  loading.value = true

  try {
    pages.value = await browserApi.pages(props.vaultId)
  } catch (error) {
    pages.value = []
    ui.fail(error)
  } finally {
    loading.value = false
  }
}

async function capture(page: BrowserPage, findingId: number | null): Promise<void> {
  busy.value = true

  try {
    const taken = await browserApi.screenshot(props.vaultId, { page_id: page.id, finding_id: findingId })
    const linked = taken.linked_flow_id !== null ? ' with its request' : ''

    ui.notify(findingId === null ? `Saved ${taken.file.name} to Files` : `Screenshot${linked} kept as evidence`)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

onMounted(() => {
  void load()

  if (!findings.items.length) {
    void findings.load()
  }
})
</script>

<template>
  <DropdownMenuLabel class="p-browser-tabs__label">Open tabs</DropdownMenuLabel>

  <p v-if="loading" class="p-browser-tabs__empty">Reading the browser…</p>
  <p v-else-if="!pages.length" class="p-browser-tabs__empty">No tab is open</p>

  <DropdownMenuSub v-for="page in pages" :key="page.id">
    <DropdownMenuSubTrigger class="p-browser-tabs__tab">
      <span class="p-browser-tabs__text">
        <span class="p-browser-tabs__title">{{ page.title || host(page.url) || 'Untitled' }}</span>
        <span class="p-browser-tabs__host">{{ host(page.url) }}<template v-if="page.host_flows"> · {{ page.host_flows }} captured</template></span>
      </span>
    </DropdownMenuSubTrigger>

    <DropdownMenuSubContent class="w-64">
      <DropdownMenuItem :disabled="page.flow_id === null" class="gap-2.5" @select="router.push({ path: '/proxy', query: { flow: String(page.flow_id) } })">
        <PIcon name="proxy" :size="14" />
        {{ page.flow_id === null ? 'Page not captured yet' : 'Open its request in History' }}
      </DropdownMenuItem>

      <DropdownMenuItem :disabled="busy" class="gap-2.5" @select="capture(page, null)">
        <PIcon name="image" :size="14" />
        Screenshot to Files
      </DropdownMenuItem>

      <DropdownMenuSub>
        <DropdownMenuSubTrigger :disabled="busy || !findings.items.length" class="gap-2.5">
          <PIcon name="bug" :size="14" />
          Screenshot as evidence of…
        </DropdownMenuSubTrigger>

        <DropdownMenuSubContent class="w-72">
          <DropdownMenuItem v-for="finding in findings.items.slice(0, MAX_FINDINGS)" :key="finding.id" @select="capture(page, finding.id)">
            <span class="truncate">{{ finding.title }}</span>
          </DropdownMenuItem>
        </DropdownMenuSubContent>
      </DropdownMenuSub>
    </DropdownMenuSubContent>
  </DropdownMenuSub>
</template>

<style scoped>
.p-browser-tabs__label {
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-browser-tabs__empty {
  margin: 2px 8px 6px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-browser-tabs__text {
  min-width: 0;
  display: flex;
  flex-direction: column;
}

.p-browser-tabs__title,
.p-browser-tabs__host {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-browser-tabs__host {
  font-size: 11px;
  color: var(--fg-faint);
}
</style>
