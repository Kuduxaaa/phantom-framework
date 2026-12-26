<script setup lang="ts">
/**
 * Template repositories, in a side panel from the signature catalogue:
 * add an HTTPS bundle (optionally with the SHA-256 you expect), see what
 * is pinned, and review a fetched update (added, changed, removed,
 * invalid and conflicting templates) before approving that exact
 * digest. Nothing is installed without approval; templates are compiled
 * as YAML, never run as code. Right click a repository (or Shift+F10)
 * to check for an update, review it, or remove the repository.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { repositoriesApi } from '@/api/resources'
import type { TemplateRepository } from '@/api/types'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'
import { onMenuKey } from '@/utils/menuKey'
import { repositoryMenu, type RepositoryAction } from '@/utils/menus/repository'
import { fmtRel } from '@/utils/time'

const props = defineProps<{ open: boolean }>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const templates = useTemplatesStore()
const ui = useUiStore()

const rows = ref<TemplateRepository[]>([])
const selected = ref<number | null>(null)
const busy = ref<boolean>(false)
const name = ref<string>('')
const url = ref<string>('')
const sha256 = ref<string>('')

const STATUS: Record<string, string> = { new: 'Not installed', review: 'Update to review', current: 'Pinned', mismatch: 'Digest mismatch', failed: 'Fetch failed' }

const current = computed<TemplateRepository | null>(() => rows.value.find((row) => row.id === selected.value) ?? null)
const review = computed(() => current.value?.pending?.review ?? null)

async function load(): Promise<void> {
  rows.value = await repositoriesApi.list().catch(() => [])

  if (selected.value === null || !rows.value.some((row) => row.id === selected.value)) selected.value = rows.value[0]?.id ?? null
}

watch(() => props.open, (value) => value && void load(), { immediate: true })

async function attempt(action: () => Promise<unknown>, done?: string): Promise<void> {
  busy.value = true

  try {
    await action()
    await load()

    if (done) ui.notify(done)
  } catch (failure) {
    ui.fail(failure)
    await load()
  } finally {
    busy.value = false
  }
}

function add(): void {
  void attempt(async () => {
    const row = await repositoriesApi.add({ name: name.value.trim(), url: url.value.trim(), sha256: sha256.value.trim() || undefined })

    selected.value = row.id
    name.value = url.value = sha256.value = ''
  }, 'Fetched; review it before anything is installed')
}

function approve(row: TemplateRepository): void {
  const digest = row.pending?.sha256

  if (!digest) return

  void attempt(async () => {
    await repositoriesApi.approve(row.id, digest)
    await templates.refresh()
  }, `Installed and pinned ${row.name}`)
}

function act(action: RepositoryAction, row: TemplateRepository): void {
  selected.value = row.id

  if (action === 'check') void attempt(() => repositoriesApi.check(row.id), 'Checked')
  else if (action === 'discard') void attempt(() => repositoriesApi.discard(row.id), 'Update discarded')
  else if (action === 'remove') void attempt(async () => {
    await repositoriesApi.remove(row.id)
    await templates.refresh()
  }, `Removed ${row.name}; its signatures stay, turned off`)
}
</script>

<template>
  <PComposer :open="open" title="Template repositories" size="lg" description="Pinned HTTPS bundles of YAML signatures. Updates wait for your review." @update:open="(value) => emit('update:open', value)">
    <div class="p-repos">
      <form class="p-repos__add" @submit.prevent="add">
        <input v-model="name" type="text" placeholder="Name" aria-label="Repository name" maxlength="120" required />
        <input v-model="url" type="url" placeholder="https://…/bundle.json" aria-label="Bundle URL" required />
        <input v-model="sha256" type="text" placeholder="Expected SHA-256 (optional)" aria-label="Expected SHA-256" pattern="[0-9a-fA-F]{64}" />
        <PButton type="submit" variant="accent" size="sm" :disabled="busy || !name.trim() || !url.trim()">Add and fetch</PButton>
      </form>

      <p v-if="!rows.length" class="p-repos__empty">No repositories. Add a bundle URL: Phantom fetches it and shows what it would install; nothing is installed until you approve it.</p>

      <div v-else class="p-repos__layout">
        <ul class="p-repos__list" aria-label="Repositories">
          <li v-for="row in rows" :key="row.id">
            <ContextMenu :modal="false">
              <ContextMenuTrigger as-child>
                <button type="button" class="p-repos__row" :class="{ 'is-active': row.id === selected }" @click="selected = row.id" @keydown="onMenuKey">
                  <strong>{{ row.name }}</strong>
                  <small :class="`is-${row.status}`">{{ STATUS[row.status] ?? row.status }}<template v-if="row.pinned_version"> · v{{ row.pinned_version }}</template> · {{ row.installed }} installed</small>
                </button>
              </ContextMenuTrigger>
              <PObjectMenu :items="repositoryMenu(row)" :label="row.name" @pick="(action: RepositoryAction) => act(action, row)" />
            </ContextMenu>
          </li>
        </ul>

        <section v-if="current" class="p-repos__detail">
          <dl>
            <div><dt>URL</dt><dd><code>{{ current.url }}</code></dd></div>
            <div><dt>Pinned</dt><dd><code>{{ current.pinned_sha256 ? current.pinned_sha256.slice(0, 16) + '…' : 'nothing yet' }}</code></dd></div>
            <div v-if="current.checked_at"><dt>Checked</dt><dd>{{ fmtRel(new Date(current.checked_at)) }}</dd></div>
          </dl>

          <p v-if="current.message" class="p-repos__message">{{ current.message }}</p>

          <template v-if="review && current.pending">
            <h3>Update {{ current.pending.version ? `v${current.pending.version}` : '' }} <code>{{ current.pending.sha256.slice(0, 16) }}…</code></h3>
            <ul class="p-repos__changes">
              <li v-for="item in review.added" :key="`a${item.path}`" class="is-added"><b>+</b> {{ item.path }} <small>{{ item.id }} · {{ item.severity }}</small></li>
              <li v-for="item in review.changed" :key="`c${item.path}`" class="is-changed"><b>~</b> {{ item.path }} <small>{{ item.id }}</small></li>
              <li v-for="item in review.removed" :key="`r${item.path}`" class="is-removed"><b>−</b> {{ item.path }} <small>turned off</small></li>
              <li v-for="item in review.invalid" :key="`i${item.path}`" class="is-invalid"><b>!</b> {{ item.path }} <small>not installed: {{ item.errors[0] }}</small></li>
              <li v-for="item in review.conflicts" :key="`x${item.path}`" class="is-invalid"><b>!</b> {{ item.path }} <small>id {{ item.id }} is taken; not installed</small></li>
            </ul>
            <p class="p-repos__note">{{ review.unchanged }} unchanged. Approving installs this exact digest; changed signatures keep their previous template in their history.</p>
            <div class="p-repos__actions">
              <PButton variant="ghost" size="sm" :disabled="busy" @click="act('discard', current)">Discard</PButton>
              <PButton variant="accent" size="sm" :disabled="busy || current.status === 'mismatch' || !(review.added.length || review.changed.length || review.removed.length)" @click="approve(current)">Approve and install</PButton>
            </div>
          </template>

          <div v-else class="p-repos__actions">
            <PButton variant="ghost" size="sm" :disabled="busy" @click="act('check', current)">Check for update</PButton>
          </div>
        </section>
      </div>
    </div>
  </PComposer>
</template>

<style scoped src="./template-repositories.css"></style>
