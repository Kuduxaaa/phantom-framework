<script setup lang="ts">
/**
 * A tag's page: everything in the workspace that carries it (captured
 * requests, targets and findings) as one line of inquiry. The sidebar
 * lists every tag of the workspace, each with a right-click menu
 * (`PTagNavRow`); the page follows annotation and tag changes live.
 */

import { computed, watch } from 'vue'
import { useRoute } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import PTagHero from '@/components/tags/PTagHero.vue'
import PTagNavRow from '@/components/tags/PTagNavRow.vue'
import PTagSections from '@/components/tags/PTagSections.vue'
import { useTagPage } from '@/composables/useTagPage'
import { useAnnotationsStore } from '@/stores/annotations'
import { useUiStore } from '@/stores/ui'
import { idParam } from '@/utils/tagPage'

const route = useRoute()
const annotations = useAnnotationsStore()
const ui = useUiStore()

const tagId = computed<number | null>(() => idParam(route.params.id))
const state = useTagPage(tagId)

const sorted = computed(() => [...annotations.tags].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)))

const counts = computed(() => ({
  requests:   state.flowRows.value.length,
  targets:    state.targetRows.value.length,
  findings:   state.findingRows.value.length,
  bookmarked: state.bookmarked.value,
  noted:      state.noted.value,
}))

watch(state.tag, (tag) => {
  document.title = tag ? `${tag.name} · Phantom` : 'Tag · Phantom'
}, { immediate: true })
</script>

<template>
  <PSecondaryNav title="Tags" :footer="`${annotations.tags.length} ${annotations.tags.length === 1 ? 'tag' : 'tags'}`">
    <template #action>
      <button type="button" class="p-tag-view__manage" title="Manage tags" @click="ui.open('tags')">
        <PIcon name="settings" :size="13" />
      </button>
    </template>

    <PTagNavRow v-for="tag in sorted" :key="tag.id" :tag="tag" :active="tag.id === tagId" />

    <p v-if="!annotations.tags.length" class="p-tag-view__none">No tags here yet. Press T on a request in History to add one.</p>
  </PSecondaryNav>

  <PMainPanel>
    <Transition name="p-tag-swap" mode="out-in">
      <div v-if="state.tag.value" :key="state.tag.value.id" class="p-tag-view">
        <PTagHero :tag="state.tag.value" :counts="counts" />

        <div v-if="state.error.value" class="p-tag-view__error">
          Could not load what carries this tag: {{ state.error.value }}
          <PButton variant="ghost" @click="state.reload()">Retry</PButton>
        </div>

        <div v-else-if="!state.loaded.value" class="p-tag-view__loading" role="status" aria-busy="true" aria-label="Loading">
          <span v-for="index in 3" :key="index" class="phantom-skeleton" aria-hidden="true" />
        </div>

        <PTagSections v-else :tag-id="state.tag.value.id" :state="state" />
      </div>

      <div v-else-if="state.loading.value || !annotations.tags.length && !state.error.value && !state.loaded.value" class="p-tag-view">
        <div class="p-tag-view__loading" role="status" aria-busy="true" aria-label="Loading">
          <span v-for="index in 3" :key="index" class="phantom-skeleton" aria-hidden="true" />
        </div>
      </div>

      <PEmptyTorii
        v-else
        title="Tag not found"
        hint="It may have been deleted, Pick one from the list."
      />
    </Transition>
  </PMainPanel>
</template>

<style scoped>
.p-tag-view {
  flex: 1;
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
  gap: 28px;
  padding: var(--page-top) var(--page-x) 64px;
}

.p-tag-view > * {
  width: 100%;
  max-width: var(--page-list);
  margin: 0;
}

.p-tag-view__manage {
  width: 24px;
  height: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-tag-view__manage:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-tag-view__none {
  margin: 8px 10px;
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-tag-view__error {
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: var(--t-base);
  color: var(--err);
}

.p-tag-view__loading {
  display: grid;
  gap: 16px;
}

.p-tag-view__loading span {
  height: 120px;
  border-radius: var(--r-4);
}

.p-tag-swap-enter-active,
.p-tag-swap-leave-active {
  transition: opacity var(--dur) var(--ease), transform var(--dur-slow) var(--ease-out);
}

.p-tag-swap-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.p-tag-swap-leave-to {
  opacity: 0;
}
</style>
