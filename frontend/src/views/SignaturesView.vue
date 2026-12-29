<script setup lang="ts">
/**
 * Signatures: the catalogue, and the active signature as an overview
 * (what it sends and looks for, read from its YAML), a visual builder and
 * its source. Builder and Source edit the same draft.
 *
 * Custom signatures are edited in place, validated by the backend while
 * typing and saved or reverted; built-ins are read-only and can be
 * duplicated into an editable copy. The tab is a UI preference.
 */

import { useLocalStorage } from '@vueuse/core'
import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PSignatureHero from '@/components/signatures/PSignatureHero.vue'
import PSignatureOverview from '@/components/signatures/PSignatureOverview.vue'
import PSignatureSidebar from '@/components/signatures/PSignatureSidebar.vue'
import PSignatureSource from '@/components/signatures/PSignatureSource.vue'
import PSignatureHistory from '@/components/signatures/PSignatureHistory.vue'
import PSignatureBuilder from '@/components/signatures/builder/PSignatureBuilder.vue'
import PTargetTabs, { type TargetTab } from '@/components/targets/PTargetTabs.vue'
import { useSignatureBuilder } from '@/composables/useSignatureBuilder'
import { useSignatureEditor } from '@/composables/useSignatureEditor'

type SignatureTab = 'overview' | 'builder' | 'source' | 'history'

const tab = useLocalStorage<SignatureTab>('phantom.signatures.tab', 'overview')

const {
  templates,
  ui,
  draft,
  status,
  saving,
  duplicating,
  toggling,
  confirmingDelete,
  deleting,
  isUser,
  loadedYaml,
  dirty,
  summary,
  successRate,
  save,
  duplicate,
  setEnabled,
  remove,
  revert,
  select,
} = useSignatureEditor()

const builder = useSignatureBuilder(draft, isUser)

const tabs = computed<TargetTab<SignatureTab>[]>(() => [
  { id: 'overview', label: 'Overview' },
  { id: 'builder',  label: dirty.value ? 'Builder ·' : 'Builder' },
  { id: 'source',   label: dirty.value ? 'Source ·' : 'Source' },
  { id: 'history',  label: 'History' },
])

const historyVersion = ref<number>(0)

/**
 * After a restore: load the restored template and show it.
 */
async function restored(): Promise<void> {
  await templates.reload()
  revert()
  historyVersion.value += 1
}
</script>

<template>
  <PSignatureSidebar @select="select" />

  <PMainPanel>
    <div v-if="!templates.active && (!templates.loaded || templates.activeId)" class="p-sig p-sig--loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>

    <Transition name="p-sig-swap" mode="out-in">
      <div v-if="templates.active" :key="templates.active.id" class="p-sig p-page">
        <div class="p-page__head">
          <PSignatureHero
            v-model:confirming="confirmingDelete"
            :template="templates.active"
            :is-user="isUser"
            :success-rate="successRate"
            :toggling="toggling"
            :duplicating="duplicating"
            :deleting="deleting"
            :can-copy="loadedYaml !== null"
            @toggle="setEnabled"
            @duplicate="duplicate"
            @remove="remove"
          />

          <PTargetTabs v-model="tab" :tabs="tabs" />
        </div>

        <div class="p-page__body">
          <PSignatureOverview
            v-if="tab === 'overview'"
            :template="templates.active"
            :summary="summary"
            :loading="loadedYaml === null"
            @source="tab = 'source'"
          />

          <PSignatureBuilder
            v-else-if="tab === 'builder'"
            :builder="builder"
            :is-user="isUser"
            :dirty="dirty"
            :saving="saving"
            :duplicating="duplicating"
            :can-copy="loadedYaml !== null"
            :status="status"
            @save="save"
            @revert="revert"
            @duplicate="duplicate"
            @source="tab = 'source'"
          />

          <PSignatureHistory
            v-else-if="tab === 'history'"
            :signature-id="templates.active.pk"
            :is-user="isUser"
            :version="historyVersion"
            @restored="restored"
          />

          <PSignatureSource
            v-else
            v-model="draft"
            :is-user="isUser"
            :dirty="dirty"
            :saving="saving"
            :duplicating="duplicating"
            :can-copy="loadedYaml !== null"
            :status="status"
            @save="save"
            @revert="revert"
            @duplicate="duplicate"
          />
        </div>
      </div>

      <PEmptyTorii
        v-else-if="templates.loaded && !templates.activeId && !templates.counts.all"
        title="No signatures yet"
        hint="Create a signature to describe a request and the response it should match."
      >
        <template #action>
          <PButton variant="secondary" @click="ui.open('signature')">
            <template #icon><PIcon name="plus" :size="12" /></template>
            New signature
          </PButton>
        </template>
      </PEmptyTorii>
    </Transition>
  </PMainPanel>
</template>

<style scoped>
.p-sig .p-page__body {
  container-type: inline-size;
}

.p-sig--loading {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 22px;
  padding: var(--page-top) var(--page-x);
}

.p-sig--loading span {
  width: 100%;
  max-width: var(--page-list);
  height: 120px;
  border-radius: var(--r-4);
}

.p-sig-swap-enter-active,
.p-sig-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur-slow) var(--ease-out);
}

.p-sig-swap-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.p-sig-swap-leave-to {
  opacity: 0;
}
</style>
