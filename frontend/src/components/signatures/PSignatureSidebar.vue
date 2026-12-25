<script setup lang="ts">
/**
 * Signature catalogue: search by name, id or tag, a filter folded into
 * the field (`PListFilter`), and the matching signatures grouped by category
 * with their severity and an "off" mark when disabled. Each row has a
 * right-click menu (`PSignatureNavRow`). The download button opens the
 * template repositories (`PTemplateRepositories`), the upload button the
 * import of Nuclei templates (`PNucleiImport`). The heading of a group
 * has a menu for all the signatures it lists (`PSignatureGroupHead`).
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import PNucleiImport from './PNucleiImport.vue'
import PSignatureGroupHead from './PSignatureGroupHead.vue'
import PSignatureNavRow from './PSignatureNavRow.vue'
import PTemplateRepositories from './PTemplateRepositories.vue'
import { computed, ref } from 'vue'
import { useSignatureList } from '@/composables/useSignatureList'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'

const emit = defineEmits<{ select: [id: string] }>()

const templates = useTemplatesStore()
const ui = useUiStore()

const { openGroup, query, filter, counts, groups, shown } = useSignatureList()

const choices = computed(() => [
  { value: 'all',    label: 'All signatures', count: counts.value.all },
  { value: 'active', label: 'Turned on',      count: counts.value.active },
  { value: 'custom', label: 'Written by you', count: counts.value.custom },
  ...(counts.value.imported ? [{ value: 'imported', label: 'From Nuclei', count: counts.value.imported }] : []),
])

/**
 * A category as words: `file-inclusion` reads "File inclusion".
 */
function readable(category: string): string {
  const words = category.replace(/[-_]/g, ' ')

  return words.charAt(0).toUpperCase() + words.slice(1)
}

const repositories = ref<boolean>(false)
const importing = ref<boolean>(false)
</script>

<template>
  <PSecondaryNav title="Signatures">
    <template #action>
      <PIconButton tooltip="Import Nuclei templates" @click="importing = true">
        <PIcon name="upload" :size="14" />
      </PIconButton>
      <PIconButton tooltip="Template repositories" @click="repositories = true">
        <PIcon name="download" :size="14" />
      </PIconButton>
      <PIconButton tooltip="New signature" shortcut="N" @click="ui.open('signature')">
        <PIcon name="plus" :size="14" />
      </PIconButton>
    </template>

    <PListFilter v-model:query="query" v-model:filter="filter" :choices="choices" placeholder="Name, id or tag…" />

    <div v-if="templates.loading && !templates.items.length" class="p-sig-side__loading" role="status" aria-busy="true" aria-label="Loading">
      <span v-for="index in 6" :key="index" class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else-if="templates.loaded && !shown" class="p-sig-side__empty">
      {{ counts.all ? 'No signature matches.' : 'No signatures yet.' }}
    </p>

    <section v-for="group in groups" :key="group.category" class="p-sig-side__group">
      <PSignatureGroupHead :label="readable(group.category)" :items="group.items" />

      <PSignatureNavRow v-for="item in group.shown" :key="item.id" :template="item" :active="item.id === templates.activeId" @select="(id: string) => emit('select', id)" />

      <button v-if="group.shown.length < group.items.length" type="button" class="p-sig-side__more" @click="openGroup(group.category)">Show all {{ group.items.length.toLocaleString() }}</button>
    </section>
  </PSecondaryNav>

  <PTemplateRepositories v-model:open="repositories" />
  <PNucleiImport v-model:open="importing" />
</template>

<style scoped>
.p-sig-side__loading {
  display: grid;
  gap: 6px;
  padding: 4px 8px;
}

.p-sig-side__loading span {
  height: 30px;
  border-radius: var(--r-2);
}

.p-sig-side__empty {
  margin: 0;
  padding: 12px 8px;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-sig-side__group {
  margin-bottom: 10px;
}

.p-sig-side__more {
  padding: 6px 8px;
  border: 0;
  background: none;
  font-size: 12px;
  color: var(--fg-muted);
  cursor: pointer;
}

.p-sig-side__more:hover {
  color: var(--fg);
}
</style>
