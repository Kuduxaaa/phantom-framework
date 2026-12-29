<script setup lang="ts">
/**
 * OOB tool: callback URLs on Phantom's public address for blind tests.
 * Make a URL, put it in a request (a parameter, a header, an XML entity),
 * and every HTTP request that reaches it appears here with its method,
 * path, headers, body and source address. Scans use the same callbacks
 * on their own (signatures with `{{interactsh-url}}`).
 *
 * Targets must reach Phantom, so the pane first asks for the address they
 * can use: one click for targets on this machine, or a tunnel's address.
 * It is saved and used at once. The open URL is polled every few seconds while it is shown. Each
 * URL row has the menu on right-click and ⋯: show requests, copy,
 * forget (Del).
 */

import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PInput from '@/components/atoms/PInput.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { DropdownMenu, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { oobApi } from '@/api/resources'
import type { OobStatus, OobToken, OobTokenDetail } from '@/api/oobTypes'
import { useUiStore } from '@/stores/ui'
import { oobTokenMenu, type OobTokenAction } from '@/utils/menus/oobToken'

const POLL_MS = 3000

const ui = useUiStore()

const status = ref<OobStatus | null>(null)
const tokens = ref<OobToken[]>([])
const selected = ref<string | null>(null)
const detail = ref<OobTokenDetail | null>(null)
const label = ref<string>('')
const busy = ref<boolean>(false)
const address = ref<string>('')
const changing = ref<boolean>(false)
const opened = ref<number | null>(null)

let timer: number | undefined

const menu = computed(() => oobTokenMenu())

async function refresh(): Promise<void> {
  try {
    tokens.value = await oobApi.list()

    if (selected.value) {
      detail.value = await oobApi.get(selected.value)
    }
  } catch {
    detail.value = null
  }
}

async function follow(): Promise<void> {
  window.clearInterval(timer)
  await refresh()
  timer = window.setInterval(() => void refresh(), POLL_MS)
}

/**
 * Save where targets reach Phantom; null goes back to the address it was
 * started with.
 */
async function setAddress(url: string | null): Promise<void> {
  busy.value = true

  try {
    status.value = await oobApi.setAddress(url)
    changing.value = false

    if (status.value.available) {
      await follow()
    }
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

function change(): void {
  address.value = status.value?.base_url ?? ''
  changing.value = true
}

onMounted(async () => {
  try {
    status.value = await oobApi.status()
  } catch (error) {
    ui.fail(error)

    return
  }

  if (status.value.available) {
    await follow()
  }
})

onBeforeUnmount(() => window.clearInterval(timer))

async function mint(): Promise<void> {
  busy.value = true

  try {
    const token = await oobApi.mint(label.value.trim())

    label.value = ''
    selected.value = token.token
    await refresh()
    await copy(token.url)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function copy(url: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(url)
    ui.notify('Callback URL copied')
  } catch {
    ui.notify(url)
  }
}

async function act(token: OobToken, action: OobTokenAction): Promise<void> {
  if (action === 'open') {
    selected.value = token.token
    opened.value = null
    await refresh()
  } else if (action === 'copy') {
    await copy(token.url)
  } else if (action === 'forget') {
    try {
      await oobApi.forget(token.token)

      if (selected.value === token.token) {
        selected.value = null
        detail.value = null
      }

      await refresh()
    } catch (error) {
      ui.fail(error)
    }
  }
}

function onKey(event: KeyboardEvent, token: OobToken): void {
  if (event.key === 'Enter') {
    event.preventDefault()
    void act(token, 'open')
  } else if (event.key === 'Delete') {
    event.preventDefault()
    void act(token, 'forget')
  }
}

function time(value: string): string {
  return new Date(value).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}
</script>

<template>
  <div class="p-oob">
    <div class="p-oob__column">
      <header class="p-oob__head">
        <div>
          <h2>Out-of-band callbacks</h2>
          <p>Put a callback URL in a request. When the target's server calls it, the request shows up here. Blind SSRF, XXE and injection show themselves this way.</p>
        </div>
      </header>

      <section v-if="status && (!status.available || changing)" class="p-oob__setup">
        <h3>Where can targets reach Phantom?</h3>
        <p>A target on the internet needs a public address that forwards to this machine, such as a tunnel. Scans use it too, and skip checks that need a callback until it is set.</p>

        <form class="p-oob__new" @submit.prevent="setAddress(address.trim())">
          <PInput v-model="address" placeholder="https://callbacks.example.com" aria-label="Address targets can reach" />
          <PButton variant="accent" type="submit" :disabled="busy || !address.trim()">Use address</PButton>
        </form>

        <div class="p-oob__choices">
          <PButton v-if="status.local_url" size="sm" variant="secondary" :disabled="busy" @click="setAddress(status.local_url)">Only targets on this machine</PButton>
          <PButton v-if="status.saved" size="sm" variant="ghost" :disabled="busy" @click="setAddress(null)">Remove address</PButton>
          <PButton v-if="changing" size="sm" variant="ghost" @click="changing = false">Cancel</PButton>
        </div>
      </section>

      <template v-else-if="status">
        <form class="p-oob__new" @submit.prevent="mint">
          <PInput v-model="label" placeholder="What it is for (optional)" aria-label="Label of the new callback URL" />
          <PButton variant="accent" type="submit" :disabled="busy">
            <template #icon><PIcon name="plus" :size="12" /></template>
            New URL
          </PButton>
        </form>

        <p class="p-oob__base">Callbacks reach <code>{{ status.base_url }}/api/v1/oob/…</code> and are kept in memory for three hours. <button type="button" class="p-oob__change" @click="change">Change address</button></p>

        <div class="p-oob__split">
          <ul class="p-oob__list" aria-label="Callback URLs">
            <li v-if="!tokens.length" class="p-oob__none">No URLs yet.</li>

            <li v-for="token in tokens" :key="token.token">
              <ContextMenu>
                <ContextMenuTrigger as-child>
                  <div
                    class="p-oob__row"
                    :class="{ 'is-on': selected === token.token }"
                    tabindex="0"
                    role="button"
                    @click="act(token, 'open')"
                    @keydown="onKey($event, token)"
                  >
                    <span class="p-oob__label">{{ token.label || 'Callback URL' }}</span>
                    <code class="p-oob__url">{{ token.url }}</code>
                    <span class="p-oob__count" :class="{ 'is-hit': token.interactions > 0 }">{{ token.interactions }}</span>

                    <DropdownMenu>
                      <DropdownMenuTrigger as-child>
                        <button type="button" class="p-oob__more" aria-label="Actions" @click.stop>
                          <PIcon name="more" :size="14" />
                        </button>
                      </DropdownMenuTrigger>
                      <PObjectMenu :items="menu" :label="token.label || 'Callback URL'" variant="dropdown" @pick="(action) => act(token, action)" />
                    </DropdownMenu>
                  </div>
                </ContextMenuTrigger>

                <PObjectMenu :items="menu" :label="token.label || 'Callback URL'" @pick="(action) => act(token, action)" />
              </ContextMenu>
            </li>
          </ul>

          <section class="p-oob__detail" aria-live="polite">
            <p v-if="!detail" class="p-oob__none">Choose a URL to see what reached it.</p>

            <template v-else>
              <p v-if="!detail.items.length" class="p-oob__none">Waiting for a request to {{ detail.url }}…</p>

              <article v-for="(item, index) in detail.items" :key="index" class="p-oob__hit">
                <button type="button" class="p-oob__hit-head" :aria-expanded="opened === index" @click="opened = opened === index ? null : index">
                  <span class="p-oob__method">{{ item.method }}</span>
                  <code>{{ item.path }}</code>
                  <span class="p-oob__from">{{ item.remote || 'unknown' }}</span>
                  <time>{{ time(item.at) }}</time>
                </button>

                <pre v-if="opened === index" class="p-oob__raw">{{ item.headers.map(([name, value]) => `${name}: ${value}`).join('\n') }}{{ item.body ? `\n\n${item.body}` : '' }}</pre>
              </article>
            </template>
          </section>
        </div>
      </template>
    </div>
  </div>
</template>

<style scoped>
.p-oob {
  flex: 1;
  min-height: 0;
  overflow: auto;
}

.p-oob__column {
  display: flex;
  flex-direction: column;
  gap: 16px;
  max-width: 1080px;
  margin: 0 auto;
  padding: 24px 28px 80px;
}

.p-oob__head h2 {
  margin: 0 0 6px;
  font-family: var(--font-display);
  font-size: var(--t-2xl);
  font-weight: 600;
  color: var(--fg);
}

.p-oob__head p,
.p-oob__base {
  margin: 0;
  max-width: 72ch;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-muted);
}

.p-oob__base code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-oob__setup {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 20px;
  border-radius: var(--r-4);
  background: var(--surface-2);
}

.p-oob__setup h3 {
  margin: 0;
  font-size: var(--t-md);
  font-weight: 600;
  color: var(--fg);
}

.p-oob__setup p {
  margin: 0;
  max-width: 72ch;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-muted);
}

.p-oob__choices {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.p-oob__change {
  color: var(--fg-muted);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-oob__change:hover {
  color: var(--fg);
}

.p-oob__new {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.p-oob__new > :first-child {
  flex: 1 1 260px;
}

.p-oob__split {
  display: grid;
  grid-template-columns: minmax(260px, 0.9fr) minmax(0, 1.4fr);
  gap: 16px;
  align-items: start;
}

.p-oob__list {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-oob__row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto auto;
  grid-template-areas: 'label count more' 'url url url';
  gap: 2px 8px;
  padding: 10px 12px;
  border-radius: var(--r-3);
  cursor: pointer;
  transition: background var(--dur-fast) var(--ease);
}

.p-oob__row:hover,
.p-oob__row.is-on {
  background: var(--hover);
}

.p-oob__row.is-on {
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-oob__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-oob__label {
  grid-area: label;
  overflow: hidden;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-oob__url {
  grid-area: url;
  overflow: hidden;
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-oob__count {
  grid-area: count;
  min-width: 22px;
  padding: 0 6px;
  border-radius: var(--r-full);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  line-height: 20px;
  text-align: center;
  color: var(--fg-subtle);
}

.p-oob__count.is-hit {
  background: color-mix(in srgb, var(--accent) 18%, transparent);
  color: var(--accent);
}

.p-oob__more {
  grid-area: more;
  width: 22px;
  height: 22px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
}

.p-oob__more:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-oob__none {
  margin: 0;
  padding: 10px 12px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-oob__detail {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.p-oob__hit {
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  overflow: hidden;
}

.p-oob__hit-head {
  width: 100%;
  display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto auto;
  align-items: center;
  gap: 10px;
  padding: 9px 12px;
  text-align: left;
  font-size: var(--t-base);
}

.p-oob__hit-head:hover {
  background: var(--hover);
}

.p-oob__hit-head code {
  overflow: hidden;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-oob__method {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg);
}

.p-oob__from,
.p-oob__hit-head time {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-oob__raw {
  margin: 0;
  padding: 10px 12px;
  max-height: 320px;
  overflow: auto;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--fg-muted);
}

@media (max-width: 899.98px) {
  .p-oob__split {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 639.98px) {
  .p-oob__column {
    padding: 18px 14px 48px;
  }

  .p-oob__hit-head {
    grid-template-columns: auto minmax(0, 1fr);
  }

  .p-oob__from,
  .p-oob__hit-head time {
    display: none;
  }
}
</style>
