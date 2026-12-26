<script setup lang="ts">
/**
 * A scan at work: what it is doing now and why, how fast it goes, the
 * tree of the site beside the requests as they go out, and the map from the
 * site to what was proved. The map can fill the screen or have a window
 * of its own. Choosing a page in the tree or the map narrows the requests to it.
 * A finished scan keeps the site and its last requests; those of a chosen
 * page come from the history too.
 */

import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { useRouter } from 'vue-router'
import type { ScanTraffic, SentRequest } from '@/api/trafficTypes'
import type { ScanLogLine } from '@/api/types'
import type { ScanResearch } from '@/api/researchTypes'
import { scansApi } from '@/api/resources'
import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import { useScanSite } from '@/composables/useScanSite'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { doingNow, plainRefs } from '@/utils/scanResearch'
import { keyOf, nearest, pace, placeOf, withHistory } from '@/utils/scanSite'
import type { ScanStage } from '@/utils/scanStages'
import PScanMap from './PScanMap.vue'
import PScanRequests from './PScanRequests.vue'
import PScanTree from './PScanTree.vue'

interface Props {
  scanId:   number
  traffic:  ScanTraffic
  research: ScanResearch | null
  stages:   ScanStage[]
  lines:    ScanLogLine[]
  live:     boolean
  paused:   boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ research: [] }>()

const ui = useUiStore()
const router = useRouter()

const picked = ref<string | null>(null)
const now = ref<number>(Date.now() / 1000)

const fullButton = ref<HTMLButtonElement | null>(null)
const full = ref<boolean>(false)

let ticker: number | undefined

const { pages, tree, places, ideas, at } = useScanSite(() => props.traffic, () => props.research, () => props.live)

const doing = computed<{ title: string; text: string } | null>(() => {
  if (!props.live && !props.paused) {
    return null
  }

  const stage = props.stages.find((item) => item.state === 'running')
  const said = props.lines[props.lines.length - 1]?.text ?? ''

  if (stage?.name === 'research' && props.research) {
    const step = doingNow(props.research)

    return { title: plainRefs(step?.item?.statement ?? t('scans.research.looking')), text: plainRefs(step?.step?.why ?? step?.item?.because ?? '') }
  }

  return { title: stage?.title ?? t('scans.live.starting'), text: said }
})

const bars = computed<number[]>(() => pace(props.traffic.requests, now.value))
const peak = computed<number>(() => Math.max(1, ...bars.value))
const inputs = computed<number>(() => pages.value.reduce((sum, page) => sum + page.params.length, 0))

const recorded = shallowRef<SentRequest[]>([])
const reading = ref<boolean>(false)
const unread = ref<boolean>(false)

const shown = computed(() => (picked.value === null
  ? props.traffic.requests
  : withHistory(recorded.value, props.traffic.requests.filter((row) => {
      const key = nearest(row.url, places.value)

      return key === picked.value || key?.startsWith(`${picked.value}/`)
    }))))

/**
 * What an empty list means: a page in the tree was always asked for, so
 * for one of those it is never that nothing was sent.
 */
const empty = computed<string>(() => {
  if (picked.value === null) {
    return t(props.traffic.sent ? 'scans.live.notKept' : 'scans.live.noRequests')
  }

  if (reading.value || unread.value) {
    return t(reading.value ? 'scans.live.reading' : 'scans.live.unread')
  }

  const page = pages.value.find((item) => keyOf(placeOf(item.url)) === picked.value)
  return page?.status
    ? t('scans.live.summaryOnly', { count: page.hits, status: page.status })
    : t('scans.live.notKept')
})

watch([picked, () => props.scanId], async ([place, id], _previous, onCleanup) => {
  recorded.value = []
  unread.value = false
  reading.value = place !== null

  if (place === null) {
    return
  }

  let current = true
  onCleanup(() => { current = false })

  try {
    const found = await scansApi.pageRequests(id, place)

    if (current) {
      recorded.value = found
    }
  } catch {
    if (current) {
      unread.value = true
    }
  } finally {
    if (current) {
      reading.value = false
    }
  }
})

const why = computed<Map<number, string>>(() => new Map((props.research?.steps ?? []).filter((step) => step.flow_id !== null).map((step) => [step.flow_id!, plainRefs(step.why)])))

function pick(key: string): void {
  picked.value = picked.value === key ? null : key
}

/**
 * Lay the map over the whole window, or put it back.
 */
async function setFull(on: boolean): Promise<void> {
  full.value = on
  await nextTick()
  fullButton.value?.focus({ preventScroll: true })
}

/**
 * Give the map its own window, or bring that window forward.
 */
function ownWindow(): void {
  const { href } = router.resolve({ name: 'scan-map', params: { id: props.scanId } })
  const opened = window.open(href, `phantom-scan-map-${props.scanId}`, 'popup,width=1320,height=860')

  if (opened) {
    opened.focus()
  } else {
    ui.notify(t('scans.live.blocked'))
  }
}

function onKey(event: KeyboardEvent): void {
  if (full.value && event.key === 'Escape') {
    event.stopPropagation()
    void setFull(false)
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKey, true)
  ticker = window.setInterval(() => props.live && (now.value = Date.now() / 1000), 1000)
})

onBeforeUnmount(() => {
  window.clearInterval(ticker)
  window.removeEventListener('keydown', onKey, true)
})
</script>

<template>
  <section class="p-live">
    <header>
      <div v-if="doing" class="p-live__now" aria-live="polite">
        <PRunningPulse :paused="paused" />
        <p><strong>{{ doing.title }}</strong><span v-if="doing.text">{{ doing.text }}</span></p>
      </div>
      <dl>
        <div v-if="live" class="p-live__pace">
          <dt>{{ t('scans.live.pace') }}</dt>
          <dd aria-hidden="true"><i v-for="(bar, index) in bars" :key="index" :class="{ 'is-on': bar }" :style="{ height: `${bar ? Math.max(12, (bar / peak) * 100) : 4}%` }" /></dd>
        </div>
        <div><dt>{{ t('scans.live.requests') }}</dt><dd>{{ traffic.sent.toLocaleString() }}</dd></div>
        <div><dt>{{ t('scans.live.pages') }}</dt><dd>{{ pages.length.toLocaleString() }}</dd></div>
        <div><dt>{{ t('scans.live.parameters') }}</dt><dd>{{ inputs.toLocaleString() }}</dd></div>
      </dl>
    </header>

    <div class="p-live__site">
      <section :aria-label="t('scans.live.site')">
        <h3>{{ t('scans.live.site') }}</h3>
        <PScanTree :tree="tree" :ideas="ideas" :live="live" :at="at" :picked="picked" @pick="pick" />
      </section>
      <section class="p-live__sent" :aria-label="t('scans.live.stream')">
        <h3>
          {{ t('scans.live.stream') }}
          <button v-if="picked" type="button" @click="picked = null">{{ picked }}<PIcon name="close" :size="11" /><span class="sr-only">{{ t('scans.live.clear') }}</span></button>
        </h3>
        <PScanRequests :key="picked ?? ''" :requests="shown" :why="why" :empty="empty" />
      </section>
    </div>

    <Teleport to="body" :disabled="!full">
      <section class="p-live__map" :class="{ 'is-full': full }" :role="full ? 'dialog' : undefined" :aria-modal="full || undefined" :aria-label="t('scans.live.map')">
        <h3>
          {{ t('scans.live.map') }}
          <button v-if="!full" type="button" class="p-live__full" @click="ownWindow">{{ t('scans.live.window') }}</button>
          <button ref="fullButton" type="button" class="p-live__full" @click="setFull(!full)">{{ t(full ? 'scans.live.exitFull' : 'scans.live.full') }}</button>
        </h3>
        <PScanMap :scan-id="scanId" :tree="tree" :research="research" :live="live" :at="at" :picked="picked" :fill="full" @pick="pick" @idea="emit('research')" />
      </section>
    </Teleport>
  </section>
</template>

<style scoped src="./scan-live.css"></style>
