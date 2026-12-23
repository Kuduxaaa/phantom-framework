<script setup lang="ts">
/**
 * What is in the workstation, as links into the guides, and the rules it
 * is built on. A tool that is not finished says so.
 */

import { computed } from 'vue'
import { useData, withBase } from 'vitepress'

import { useKuro } from '../i18n'

interface Pillar {
  title  : string
  body   : string
  link   : string
  status : 'available' | 'partial'
  note?  : string
}

interface Principle {
  title : string
  body  : string
}

const { frontmatter } = useData()
const { strings }     = useKuro()

const pillars    = computed<Pillar[]>(() => frontmatter.value.pillars ?? [])
const principles = computed<Principle[]>(() => frontmatter.value.principles ?? [])
</script>

<template>
  <section v-if="pillars.length" class="kuro-section" aria-labelledby="kuro-pillars">
    <h2 id="kuro-pillars" class="kuro-section__title">{{ strings.pillars.title }}</h2>

    <div class="kuro-pillars">
      <a v-for="pillar in pillars" :key="pillar.title" class="kuro-pillar" :href="withBase(pillar.link)">
        <h3 class="kuro-pillar__title">
          {{ pillar.title }}
          <span class="kuro-pillar__arrow" aria-hidden="true">→</span>
        </h3>

        <p class="kuro-pillar__body">{{ pillar.body }}</p>
        <p v-if="pillar.status !== 'available'" class="kuro-pillar__note">{{ pillar.note ?? strings.pillars.inProgress }}</p>
      </a>
    </div>
  </section>

  <section v-if="principles.length" class="kuro-section" aria-labelledby="kuro-principles">
    <h2 id="kuro-principles" class="kuro-section__title">{{ strings.principles.title }}</h2>

    <dl class="kuro-principles">
      <div v-for="principle in principles" :key="principle.title" class="kuro-principle">
        <dt>{{ principle.title }}</dt>
        <dd>{{ principle.body }}</dd>
      </div>
    </dl>
  </section>
</template>
