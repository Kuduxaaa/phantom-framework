<script setup lang="ts">
/**
 * Four screens of the workstation, one at a time, in the order the work
 * goes: ask, look at the traffic, record, report. The pictures are the
 * real interface with sample data.
 */

import { computed, ref } from 'vue'
import { useData, withBase } from 'vitepress'

import { useKuro } from '../i18n'

interface Step {
  title : string
  body  : string
  image : string
  alt   : string
}

const { frontmatter } = useData()
const { strings }     = useKuro()

const active = ref<number>(0)

const steps = computed<Step[]>(() => frontmatter.value.tour ?? [])
</script>

<template>
  <section v-if="steps.length" class="kuro-tour" :aria-label="strings.tour">
    <figure class="kuro-tour__frame">
      <img
        v-for="(step, index) in steps"
        v-show="index === active"
        :key="step.image"
        :src="withBase(step.image)"
        :alt="step.alt"
        :loading="index === 0 ? 'eager' : 'lazy'"
        width="1440"
        height="860"
      >
    </figure>

    <div class="kuro-tour__steps">
      <button
        v-for="(step, index) in steps"
        :key="step.title"
        type="button"
        class="kuro-tour__step"
        :class="{ 'is-active': index === active }"
        :aria-pressed="index === active"
        @click="active = index"
      >
        <strong>{{ step.title }}</strong>
        <span>{{ step.body }}</span>
      </button>
    </div>
  </section>
</template>
