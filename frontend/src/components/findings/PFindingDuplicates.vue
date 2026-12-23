<script setup lang="ts">
/**
 * Possible duplicates to review: groups of findings on the same target,
 * from the same signature (or with the same title), at the same URL
 * (query values aside) and parameter. Nothing is merged until you merge
 * it. In each group one finding is kept (the oldest unless you choose
 * another); merge one finding or the whole group into it. A merged
 * finding keeps its data, is marked `duplicate` and can be split out
 * from its inspector. Every row has the same actions on right click.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { toFinding } from '@/api/adapters'
import type { DuplicateGroup } from '@/api/types'
import { useFindingsStore } from '@/stores/findings'
import { useUiStore } from '@/stores/ui'
import type { Finding } from '@/types'
import { duplicateMenu, type DuplicateAction } from '@/utils/menus/finding'
import { onMenuKey } from '@/utils/menuKey'
import { maskUrl } from '@/utils/secrets'

interface Props {
  open:   boolean
  groups: DuplicateGroup[]
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean]; changed: [] }>()

const findings = useFindingsStore()
const ui = useUiStore()

const kept = ref<Record<string, number>>({})
const busy = ref<boolean>(false)

const rows = computed(() => props.groups.map((group) => ({ ...group, members: group.findings.map(toFinding) })))

watch(() => props.groups, (groups) => {
  kept.value = Object.fromEntries(groups.map((group) => [group.key, kept.value[group.key] ?? group.primary_id]))
}, { immediate: true })

async function merge(group: DuplicateGroup, ids: number[]): Promise<void> {
  const into = kept.value[group.key] ?? group.primary_id

  busy.value = true

  try {
    for (const id of ids.filter((item) => item !== into)) {
      await findings.merge(id, into)
    }

    ui.notify(`Merged ${ids.length === 1 ? 'one finding' : `${ids.length - 1} findings`} into #${into}`)
    emit('changed')
  } catch (failure) {
    ui.fail(failure)
  } finally {
    busy.value = false
  }
}

function openFinding(finding: Finding): void {
  findings.inspect(finding.id)
  emit('update:open', false)
}

function run(action: DuplicateAction, group: DuplicateGroup, finding: Finding): void {
  if (action === 'open') {
    openFinding(finding)
  } else if (action === 'keep') {
    kept.value = { ...kept.value, [group.key]: finding.id }
  } else {
    void merge(group, [finding.id])
  }
}
</script>

<template>
  <PComposer
    :open="open"
    title="Possible duplicates"
    size="lg"
    description="Findings that share a target, a source, a URL (query values aside) and a parameter. Review each group; nothing is merged until you merge it."
    @update:open="(value) => emit('update:open', value)"
  >
    <p v-if="!rows.length" class="p-dups__empty">No possible duplicates left. Merged findings can be split out from their inspector.</p>

    <section v-for="group in rows" :key="group.key" class="p-dups__group" :aria-label="group.reason">
      <header class="p-dups__head">
        <span>{{ group.reason }} · {{ group.members.length }} findings</span>
        <PButton variant="secondary" size="sm" :disabled="busy" @click="merge(group, group.members.map((item) => item.id))">Merge all into #{{ kept[group.key] }}</PButton>
      </header>

      <ul class="p-dups__list">
        <li v-for="finding in group.members" :key="finding.id">
          <ContextMenu :modal="false">
            <ContextMenuTrigger as-child>
              <div class="p-dups__row" :class="{ 'is-kept': kept[group.key] === finding.id }" tabindex="0" @keydown="onMenuKey" @keydown.enter.self="openFinding(finding)">
                <label class="p-dups__keep" :title="kept[group.key] === finding.id ? 'Kept' : 'Keep this one'">
                  <input v-model="kept[group.key]" type="radio" :name="`keep-${group.key}`" :value="finding.id" :aria-label="`Keep finding ${finding.id}`" />
                </label>
                <PSeverityBadge :level="finding.severity" />
                <button type="button" class="p-dups__main" @click="openFinding(finding)">
                  <span class="p-dups__title">#{{ finding.id }} · {{ finding.title }}</span>
                  <span class="p-dups__url">{{ maskUrl(finding.affected_url) || 'No URL' }}<template v-if="finding.affected_parameter"> · {{ finding.affected_parameter }}</template></span>
                </button>
                <span class="p-dups__status">{{ finding.status.toLowerCase().replace(/_/g, ' ') }}</span>
                <span v-if="kept[group.key] === finding.id" class="p-dups__tag">Kept</span>
                <button v-else type="button" class="p-dups__merge" :disabled="busy" @click="merge(group, [finding.id])">Merge</button>
              </div>
            </ContextMenuTrigger>

            <PObjectMenu :items="duplicateMenu(kept[group.key] === finding.id)" :label="finding.title" @pick="(action: DuplicateAction) => run(action, group, finding)" />
          </ContextMenu>
        </li>
      </ul>
    </section>
  </PComposer>
</template>

<style scoped src="./duplicates.css"></style>
