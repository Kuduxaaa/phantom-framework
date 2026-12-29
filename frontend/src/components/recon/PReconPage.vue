<script setup lang="ts">
/**
 * One recon run: the steps while they go, and what they learned as an
 * overview, the names under the host and the archived addresses. The next
 * step, a scan, is one click away.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import PBackLink from '@/components/atoms/PBackLink.vue'
import PButton from '@/components/atoms/PButton.vue'
import PDisclosure from '@/components/atoms/PDisclosure.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import PTargetTabs from '@/components/targets/PTargetTabs.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import PReconArchive from './PReconArchive.vue'
import PReconGlance from './PReconGlance.vue'
import PReconNames from './PReconNames.vue'
import PReconOverview from './PReconOverview.vue'
import PReconSteps from './PReconSteps.vue'
import type { ReconRun } from '@/api/reconTypes'
import { useReconStore } from '@/stores/recon'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { reconHost } from '@/utils/recon'
import { counted } from '@/utils/scanView'
import { fmtRel } from '@/utils/time'

type Tab = 'overview' | 'names' | 'archive'

interface Props {
  run: ReconRun
}

const props = defineProps<Props>()

const recon = useReconStore()
const targets = useTargetsStore()
const ui = useUiStore()
const router = useRouter()

const tab = ref<Tab>('overview')
const busy = ref<boolean>(false)

const running = computed<boolean>(() => props.run.status === 'running')
const done = computed<string>(() => {
  const count = (state: string): number => props.run.steps.filter((step) => step.state === state).length

  return [counted(count('done'), 'step'), count('skipped') ? `${count('skipped')} skipped` : '', count('failed') ? `${count('failed')} left on read` : ''].filter(Boolean).join(', ')
})

const line = computed<string>(() => [
  props.run.active ? '' : 'Quiet look',
  running.value ? 'Snooping around' : props.run.status === 'completed' ? fmtRel(new Date(props.run.finished_at ?? props.run.created_at)) : `${props.run.status.charAt(0).toUpperCase()}${props.run.status.slice(1)} ${fmtRel(new Date(props.run.finished_at ?? props.run.created_at))}`,
  props.run.actor === 'agent' ? 'Started by the agent' : '',
].filter(Boolean).join(' · '))

const tabs = computed<{ id: Tab; label: string; count?: number }[]>(() => [
  { id: 'overview', label: 'Overview' },
  ...(props.run.result.subdomains ? [{ id: 'names' as const, label: 'Subdomains', count: props.run.result.subdomains.total }] : []),
  ...(props.run.result.archive ? [{ id: 'archive' as const, label: 'Archive', count: props.run.result.archive.total }] : []),
])

async function act(work: () => Promise<void>): Promise<void> {
  busy.value = true

  try {
    await work()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

const again = (): Promise<void> => act(async () => {
  await router.push(`/recon/${(await recon.start(reconHost(props.run), props.run.active)).id}`)
})

const scan = (): Promise<void> => act(async () => {
  const name = reconHost(props.run)
  const target = targets.items.find((item) => [name, props.run.host].includes(item.identifier.toLowerCase())) ?? await targets.create({ identifier: name, target_type: 'WEB' })

  ui.open('scan', { targetId: target.id })
})

const remove = (): Promise<void> => act(async () => {
  await recon.remove(props.run.id)
  await router.push('/recon')
})
</script>

<template>
  <div class="p-recon">
    <div class="p-recon__inner">
      <PBackLink to="/recon" label="Recon" />

      <header>
        <div>
          <h1>{{ reconHost(run) }}</h1>
          <p>{{ line }}</p>
        </div>
        <div class="p-recon__acts">
          <PButton v-if="running" :disabled="busy" @click="act(() => recon.cancel(run.id))">Stop</PButton>
          <PButton v-else :disabled="busy" @click="again">Look again</PButton>
          <PButton variant="primary" :disabled="busy" @click="scan">
            <template #icon><PIcon name="scan" :size="12" /></template>
            Scan this host
          </PButton>
          <PMoreMenu v-if="!running" label="More">
            <DropdownMenuItem @select="remove"><PIcon name="trash" :size="13" /> Delete this run</DropdownMenuItem>
          </PMoreMenu>
        </div>
      </header>

      <p v-if="run.error" class="p-recon__error" role="alert">{{ run.error }}</p>

      <section v-if="running" class="p-recon__card"><PReconSteps :steps="run.steps" /></section>

      <PReconGlance :run="run" @open="tab = $event" />

      <PTargetTabs v-if="tabs.length > 1" v-model="tab" :tabs="tabs" />

      <PReconNames v-if="tab === 'names' && run.result.subdomains" :found="run.result.subdomains" />
      <PReconArchive v-else-if="tab === 'archive' && run.result.archive" :found="run.result.archive" />
      <template v-else>
        <PReconOverview :run="run" />
        <PDisclosure v-if="!running" title="How we got here" :hint="done">
          <PReconSteps class="p-recon__steps" :steps="run.steps" />
        </PDisclosure>
      </template>
    </div>
  </div>
</template>

<style scoped>
.p-recon {
  flex: 1;
  min-height: 0;
  overflow: auto;
  container-type: inline-size;
}

.p-recon__inner {
  display: flex;
  flex-direction: column;
  gap: 24px;
  max-width: calc(var(--page-list) + 2 * var(--page-x));
  padding: var(--page-top) var(--page-x) 56px;
}

.p-recon header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
}

.p-recon h1 {
  margin: 0;
  overflow-wrap: anywhere;
  font-size: var(--title);
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.25;
}

.p-recon header p {
  margin: 6px 0 0;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-recon__acts {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 8px;
}

.p-recon__error {
  margin: 0;
  font-size: var(--t-base);
  color: var(--err);
}

.p-recon__card {
  padding: 24px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
}

.p-recon__steps {
  padding: 8px 0 8px 20px;
}

@container (max-width: 820px) {
  .p-recon__inner {
    padding: 28px 24px 40px;
  }
}

@container (max-width: 560px) {
  .p-recon__inner {
    padding: 20px 16px 32px;
  }

  .p-recon header {
    flex-direction: column;
    gap: 16px;
  }
}
</style>
