<script setup lang="ts">
/**
 * The top of the home page: what Phantom is in one line, the install
 * command and where to start reading. A sentence of the title never
 * breaks in two. Text comes from the frontmatter of
 * each language's home page.
 */

import { computed } from 'vue'
import { useData, withBase } from 'vitepress'

import HomeInstall from './HomeInstall.vue'

interface Intro {
  name    : string
  text    : string
  tagline : string
  actions : { text: string, link: string }[]
}

const { frontmatter } = useData()

const intro = computed<Intro | undefined>(() => frontmatter.value.intro)
const parts = computed<string[]>(() => intro.value?.text.split(/(?<=\.)\s/) ?? [])
</script>

<template>
  <header v-if="intro" class="kuro-hero">
    <h1 class="kuro-hero__title">
      <template v-for="part in parts" :key="part"><span>{{ part }}</span>{{ ' ' }}</template>
    </h1>
    <p class="kuro-hero__tagline">{{ intro.tagline }}</p>

    <HomeInstall />

    <nav class="kuro-hero__actions" :aria-label="intro.name">
      <a
        v-for="(action, index) in intro.actions"
        :key="action.link"
        class="kuro-button"
        :class="{ 'is-primary': index === 0 }"
        :href="withBase(action.link)"
      >
        {{ action.text }}
      </a>
    </nav>
  </header>
</template>
