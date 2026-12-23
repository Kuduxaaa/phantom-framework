<script setup lang="ts">
/**
 * Default layout with the home page's own sections: the hero with the
 * install line, the tour, the guide to the tools and the principles.
 * Milestone pages get their progress summary above the content; every
 * doc page gets its Markdown actions above the footer. Kuro's own
 * strings follow the page's language, and the language of every page
 * read is remembered for the redirect at the site root. Escape closes
 * the mobile menu.
 */

import { onMounted, watch } from 'vue'
import DefaultTheme from 'vitepress/theme-without-fonts'

import HomeGuide from './components/HomeGuide.vue'
import HomeHero from './components/HomeHero.vue'
import HomeTour from './components/HomeTour.vue'
import PageMarkdown from './components/PageMarkdown.vue'
import RoadmapMilestoneHeader from './components/roadmap/RoadmapMilestoneHeader.vue'
import { useNavEscape } from './composables/navEscape'
import { useKuro } from './i18n'
import { rememberLanguage } from './i18n/storage'

const { Layout } = DefaultTheme

const { lang } = useKuro()

useNavEscape()

onMounted(() => {
  rememberLanguage(lang.value)
  watch(lang, rememberLanguage)
})
</script>

<template>
  <Layout>
    <template #doc-before>
      <RoadmapMilestoneHeader />
    </template>

    <template #doc-footer-before>
      <PageMarkdown />
    </template>

    <template #home-hero-before>
      <HomeHero />
      <HomeTour />
      <HomeGuide />
    </template>
  </Layout>
</template>
