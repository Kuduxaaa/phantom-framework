<script setup lang="ts">
/**
 * Top of a tag's page: the tag as a large chip (click the name to rename,
 * the dot to recolour), a quiet row of figures, a link to History
 * filtered to it, and delete with an in-place confirmation that says
 * how many objects carry it and returns to the previous page.
 */

import { ref, toRef } from 'vue'
import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PTagDeleteConfirm from '@/components/annotations/PTagDeleteConfirm.vue'
import PTagPalette from '@/components/annotations/PTagPalette.vue'
import type { Tag } from '@/api/annotationTypes'
import { useTagEditing } from '@/composables/useTagEditing'
import { tagHex, tagStyle } from '@/utils/tagColors'
import { historyLink } from '@/utils/tagPage'

interface Props {
  tag:    Tag
  counts: { requests: number; targets: number; findings: number; bookmarked: number; noted: number }
}

const props = defineProps<Props>()

const router = useRouter()

const field = ref<HTMLInputElement | null>(null)

const { renaming, name, picking, confirming, busy, startRename, rename, recolor, remove } = useTagEditing(toRef(props, 'tag'), field)

async function deleteTag(): Promise<void> {
  if (await remove()) {
    if (window.history.length > 1) {
      router.back()
    } else {
      void router.push('/proxy')
    }
  }
}
</script>

<template>
  <header class="p-tag-hero">
    <h1 class="sr-only">Tag {{ tag.name }}</h1>
    <div class="p-tag-hero__top">
      <div class="p-tag-hero__identity">
        <span class="p-tag-hero__eyebrow">Tag</span>

        <div class="p-tag-hero__chip" :style="tagStyle(tag.color)">
          <button type="button" class="p-tag-hero__dot" :aria-label="`Colour of ${tag.name}`" title="Change colour" @click="picking = !picking" />

          <input
            v-if="renaming"
            ref="field"
            v-model="name"
            class="p-tag-hero__input"
            maxlength="48"
            spellcheck="false"
            :aria-label="`Rename ${tag.name}`"
            @keydown.enter.prevent="rename"
            @keydown.esc.stop.prevent="renaming = false"
            @blur="rename"
          />
          <button v-else type="button" class="p-tag-hero__name" title="Rename" @click="startRename">{{ tag.name }}</button>
        </div>

        <Transition name="p-tag-hero-fade">
          <PTagPalette v-if="picking" class="p-tag-hero__palette" :current="tag.color" :label="`Colour of ${tag.name}`" @pick="recolor" />
        </Transition>
      </div>

      <div class="p-tag-hero__actions">
        <PButton variant="secondary" @click="router.push(historyLink(tag.id))">
          <template #icon><PIcon name="proxy" :size="12" /></template>
          Show in History
        </PButton>
        <PButton v-if="!confirming" variant="ghost" :disabled="busy" @click="confirming = true">Delete</PButton>
      </div>
    </div>

    <PTagDeleteConfirm v-if="confirming" :count="tag.count" :busy="busy" @keep="confirming = false" @remove="deleteTag" />

    <dl class="p-tag-hero__figures">
      <div><dt>Requests</dt><dd>{{ counts.requests.toLocaleString() }}</dd></div>
      <div><dt>Targets</dt><dd>{{ counts.targets.toLocaleString() }}</dd></div>
      <div><dt>Findings</dt><dd>{{ counts.findings.toLocaleString() }}</dd></div>
      <div><dt>Bookmarked</dt><dd>{{ counts.bookmarked.toLocaleString() }}</dd></div>
      <div><dt>With notes</dt><dd>{{ counts.noted.toLocaleString() }}</dd></div>
    </dl>

    <span class="p-tag-hero__glow" :style="{ background: tagHex(tag.color) }" aria-hidden="true" />
  </header>
</template>

<style scoped>
.p-tag-hero {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 22px;
}

.p-tag-hero__top {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 24px;
  flex-wrap: wrap;
}

.p-tag-hero__identity {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 10px;
  min-width: 0;
}

.p-tag-hero__eyebrow,
.p-tag-hero__figures dt {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-tag-hero__chip {
  display: inline-flex;
  align-items: center;
  gap: 12px;
  height: 52px;
  padding: 0 20px 0 16px;
  border-radius: var(--r-4);
}

.p-tag-hero__dot {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
  border-radius: 50%;
  background: var(--tag);
  box-shadow: 0 0 0 4px color-mix(in srgb, var(--tag) 22%, transparent);
  transition: transform var(--dur-fast) var(--ease-out);
  position: relative;
}

.p-tag-hero__dot::after {
  content: '';
  position: absolute;
  inset: -5px -5px;
}

.p-tag-hero__dot:hover {
  transform: scale(1.15);
}

.p-tag-hero__name,
.p-tag-hero__input {
  font-family: var(--font-display);
  font-size: var(--title);
  font-weight: 500;
  letter-spacing: -0.02em;
  color: inherit;
}

.p-tag-hero__input {
  width: 16ch;
  border: 0;
  outline: none;
  background: transparent;
}

.p-tag-hero__palette {
  position: absolute;
  top: calc(100% + 8px);
  left: 0;
  z-index: 2;
  display: flex;
  gap: 6px;
  padding: 8px;
  border-radius: var(--r-3);
  background: var(--floating);
  box-shadow: var(--shadow-floating), inset 0 0 0 1px var(--line);
}




.p-tag-hero__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-tag-hero__figures {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 4px;
  margin: 0;
}

.p-tag-hero__figures div {
  padding: 4px 16px 4px 0;
}

.p-tag-hero__figures dd {
  margin: 4px 0 0;
  font-family: var(--font-display);
  font-size: var(--t-2xl);
  font-weight: 500;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
}

.p-tag-hero__glow {
  position: absolute;
  top: -80px;
  left: -60px;
  width: 260px;
  height: 160px;
  border-radius: 50%;
  opacity: 0.07;
  filter: blur(60px);
  pointer-events: none;
}

.p-tag-hero-fade-enter-active,
.p-tag-hero-fade-leave-active {
  transition: opacity var(--dur) var(--ease), transform var(--dur) var(--ease-out);
}

.p-tag-hero-fade-enter-from,
.p-tag-hero-fade-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}

@media (max-width: 639.98px) {
  .p-tag-hero__figures {
    grid-template-columns: repeat(3, minmax(0, 1fr));
    row-gap: 14px;
  }
}
</style>
