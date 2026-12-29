<script setup lang="ts">
/**
 * One request that shows a finding: what was sent and what came back,
 * with the payload marked in both. The request as text, copied as cURL
 * or shown in the message viewer, is one step away. Secrets are masked;
 * the viewer can reveal them.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import type { EvidenceMatch } from '@/types'
import { extractedEntries, markedParts, matchBody, matchCurl, matchTitle } from '@/utils/findingView'
import { maskText, maskUrl } from '@/utils/secrets'

interface Props {
  match: EvidenceMatch
  index: number
}

const props = defineProps<Props>()

const ui = useUiStore()

const open = defineModel<boolean>('open', { default: false })
const raw = ref<boolean>(false)

const payload = computed<string>(() => maskText(props.match.payload ?? ''))
const address = computed(() => {
  const url = maskUrl(props.match.url ?? '—')
  const sent = [payload.value, encodeURI(payload.value), encodeURIComponent(payload.value)].find((form) => form.length > 1 && url.includes(form))

  return markedParts(url, sent ?? '')
})

const answer = computed(() => markedParts(maskText(props.match.reflection ?? ''), payload.value))
const extracted = computed(() => extractedEntries(props.match))
const body = computed<string>(() => matchBody(props.match))
const height = computed<number>(() => Math.min(260, 76 + body.value.split('\n').length * 20))

async function copyCurl(): Promise<void> {
  try {
    await navigator.clipboard.writeText(maskText(matchCurl(props.match) ?? ''))
    ui.notify(t('findings.proof.curlCopied'))
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <article class="p-match" :class="{ 'is-open': open }">
    <button type="button" class="p-match__head" :aria-expanded="open" @click="open = !open">
      <PIcon name="chevron-right" :size="12" />
      <b>{{ match.method ?? 'GET' }}</b>
      <code><component :is="part.marked ? 'mark' : 'span'" v-for="(part, at) in address" :key="at">{{ part.text }}</component></code>
      <span v-if="match.status_code" class="p-match__status">{{ match.status_code }}</span>
    </button>

    <div v-if="open" class="p-match__body">
      <dl v-if="payload || match.reflection || extracted.length">
        <div v-if="payload"><dt>{{ t('findings.proof.sent') }}</dt><dd><mark>{{ payload }}</mark></dd></div>
        <div v-if="match.reflection"><dt>{{ t('findings.proof.answered') }}</dt><dd><component :is="part.marked ? 'mark' : 'span'" v-for="(part, at) in answer" :key="at">{{ part.text }}</component></dd></div>
        <div v-for="[key, value] in extracted" :key="key"><dt>{{ key }}</dt><dd>{{ maskText(value) }}</dd></div>
      </dl>

      <footer>
        <button type="button" :aria-expanded="raw" @click="raw = !raw">{{ t(raw ? 'findings.proof.hideRequest' : 'findings.proof.request') }}</button>
        <button v-if="matchCurl(match)" type="button" @click="copyCurl">{{ t('findings.proof.curl') }}</button>
      </footer>

      <div v-if="raw" class="p-match__raw" :style="{ height: `${height}px` }">
        <PMessageView :label="matchTitle(match, index)" :head="body" :marks="match.payload ? [match.payload] : []" />
      </div>
    </div>
  </article>
</template>

<style scoped>
.p-match + .p-match {
  border-top: 1px solid var(--line);
}

.p-match__head {
  display: grid;
  grid-template-columns: 12px auto minmax(0, 1fr) auto;
  align-items: baseline;
  gap: 12px;
  width: 100%;
  padding: 12px 18px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.55;
  text-align: left;
}

.p-match__head:hover {
  background: var(--hover);
}

.p-match__head:focus-visible {
  outline-offset: -2px;
  border-radius: var(--r-4);
}

.p-match__head svg {
  align-self: center;
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

.p-match__head[aria-expanded='true'] svg {
  transform: rotate(90deg);
}

.p-match__head mark {
  padding-inline: 0;
  border-radius: var(--r-1);
}

.p-match__head b {
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-match__head code {
  overflow: hidden;
  font: inherit;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.is-open .p-match__head code {
  overflow-wrap: anywhere;
  white-space: normal;
}

.p-match__status {
  color: var(--fg-subtle);
}

.p-match dl {
  display: grid;
  gap: 16px;
  margin: 0;
  padding: 6px 18px 14px 42px;
}

.p-match dl > div {
  position: relative;
}

.p-match dl > div::before {
  content: '';
  position: absolute;
  top: 7px;
  left: -21.5px;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--tone, var(--accent));
}

.p-match dl > div:not(:last-child)::after {
  content: '';
  position: absolute;
  top: 19px;
  bottom: -18px;
  left: -18.5px;
  width: 1px;
  background: var(--line-strong);
}

.p-match dt {
  margin-bottom: 6px;
  font-size: var(--t-base);
  line-height: 1.6;
  overflow-wrap: anywhere;
  color: var(--fg-subtle);
}

.p-match dd {
  max-height: 220px;
  margin: 0;
  padding: 10px 14px;
  overflow: auto;
  border-radius: var(--r-2);
  background: var(--surface);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.65;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.p-match mark {
  padding: 1px 3px;
  border-radius: var(--r-1);
  color: inherit;
  background: color-mix(in srgb, var(--tone, var(--accent)) 26%, transparent);
}

.p-match footer {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 18px;
  padding: 4px 18px 18px 42px;
}

.p-match footer button {
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-match footer button:hover {
  color: var(--fg);
}

.p-match__raw {
  display: flex;
  flex-direction: column;
  border-top: 1px solid var(--line);
}

@container finding (max-width: 480px) {
  .p-match dl,
  .p-match footer {
    padding-left: 38px;
  }
}
</style>
