<script setup lang="ts">
/**
 * The install command under the hero: one line per system with a copy
 * action. The visitor's own system is chosen first; the note under it
 * says what the command does.
 */

import { computed, onMounted, ref } from 'vue'

import { quickStart } from '../data/quickStart'
import { useKuro } from '../i18n'

const { strings } = useKuro()

const active = ref<string>('unix')
const copied = ref<boolean>(false)

const current = computed(() => quickStart.find((tab) => tab.id === active.value) ?? quickStart[0])

onMounted(() => {
  active.value = /windows/i.test(navigator.userAgent) ? 'windows' : 'unix'
})

/**
 * Copy the command of the chosen system.
 */
async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(current.value.command)
    copied.value = true
    window.setTimeout(() => (copied.value = false), 1400)
  } catch {
    copied.value = false
  }
}
</script>

<template>
  <section class="kuro-install" :aria-label="strings.install.label">
    <div class="kuro-install__tabs" role="group" :aria-label="strings.install.system">
      <button
        v-for="tab in quickStart"
        :key="tab.id"
        type="button"
        class="kuro-install__tab"
        :class="{ 'is-active': tab.id === active }"
        :aria-pressed="tab.id === active"
        @click="active = tab.id"
      >
        {{ tab.label }}
      </button>
    </div>

    <div class="kuro-install__line">
      <code>{{ current.command }}</code>

      <button type="button" class="kuro-install__copy" @click="copy">
        {{ copied ? strings.install.copied : strings.install.copy }}
      </button>
    </div>

    <p class="kuro-install__note" aria-live="polite">{{ strings.install.notes[current.id] }}</p>
  </section>
</template>
