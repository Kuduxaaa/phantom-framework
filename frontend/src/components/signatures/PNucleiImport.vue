<script setup lang="ts">
/**
 * Import Nuclei HTTP templates, one .yaml or a .zip of them. Choosing a
 * file reads it on the backend without storing anything and says what
 * would come in, what would be left out and why. The reasons open to
 * show examples.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { useNucleiImport } from '@/composables/useNucleiImport'
import { formatBytes } from '@/utils/format'

const open = defineModel<boolean>('open', { required: true })

const state = useNucleiImport()
const dragging = ref<boolean>(false)
const picker = ref<HTMLInputElement | null>(null)

const figures = computed(() => {
  const result = state.preview.value

  return result
    ? [
        { label: 'New', value: result.added },
        { label: 'Changed', value: result.changed },
        { label: 'Already here', value: result.unchanged },
        { label: 'Left out', value: result.skipped },
      ]
    : []
})

watch(open, (value) => {
  if (!value) state.reset()
})

function onDrop(event: DragEvent): void {
  dragging.value = false
  void state.choose(event.dataTransfer?.files[0] ?? null)
}

function onPick(event: Event): void {
  const input = event.target as HTMLInputElement

  void state.choose(input.files?.[0] ?? null)
  input.value = ''
}

async function submit(): Promise<void> {
  if (await state.run()) open.value = false
}
</script>

<template>
  <PComposer v-model:open="open" title="Import Nuclei templates" description="HTTP templates become signatures you can read, edit and turn off. One that Phantom cannot run exactly as written is left out.">
    <button
      type="button"
      class="p-nuclei__drop"
      :class="{ 'is-dragging': dragging }"
      @dragover.prevent="dragging = true"
      @dragleave="dragging = false"
      @drop.prevent="onDrop"
      @click="picker?.click()"
    >
      <PIcon name="upload" :size="18" />
      <strong>{{ state.file.value ? state.file.value.name : 'Drop a .yaml or .zip file or click to choose' }}</strong>
      <span>{{ state.file.value ? `${formatBytes(state.file.value.size)} · click to choose another` : 'Up to 50 MB' }}</span>
    </button>
    <input ref="picker" type="file" accept=".yaml,.yml,.zip" aria-label="Nuclei templates" hidden @change="onPick" />

    <div v-if="state.checking.value" class="p-nuclei__loading" role="status" aria-busy="true" aria-label="Reading the templates">
      <span v-for="index in 3" :key="index" class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else-if="state.error.value" class="p-nuclei__error" role="alert">{{ state.error.value }}</p>

    <template v-else-if="state.preview.value">
      <dl class="p-nuclei__figures">
        <div v-for="figure in figures" :key="figure.label">
          <dt>{{ figure.label }}</dt>
          <dd>{{ figure.value.toLocaleString() }}</dd>
        </div>
      </dl>

      <label v-if="state.preview.value.added" class="p-nuclei__option">
        <input v-model="state.active.value" type="checkbox" />
        Turn the new ones on
        <span>
          Those that are on run in every scan with signatures<template v-if="state.preview.value.requests">, about {{ state.preview.value.requests.toLocaleString() }} requests to each address</template>.
          <template v-if="state.preview.value.quiet">{{ state.preview.value.quiet.toLocaleString() }} that can change, lock or load a target {{ state.preview.value.quiet === 1 ? 'stays' : 'stay' }} off.</template>
        </span>
      </label>

      <section v-if="state.preview.value.refused.length" class="p-nuclei__refused">
        <h3>Left out</h3>
        <details v-for="item in state.preview.value.refused" :key="item.reason">
          <summary><span>{{ item.reason }}</span><b>{{ item.count.toLocaleString() }}</b></summary>
          <ul>
            <li v-for="example in item.examples" :key="example.path">
              <code>{{ example.path }}</code>
              <small v-if="example.detail">{{ example.detail }}</small>
            </li>
          </ul>
        </details>
      </section>
    </template>

    <template #footer>
      <PButton variant="ghost" @click="open = false">Cancel</PButton>
      <PButton variant="accent" :disabled="!state.count.value || state.importing.value" @click="submit">
        {{ state.importing.value ? 'Importing…' : state.count.value ? `Import ${state.count.value.toLocaleString()}` : 'Import' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped src="./nuclei-import.css"></style>
