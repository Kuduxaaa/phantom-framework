<script setup lang="ts">
/**
 * What a skill says: flagged instructions first when the scanner found
 * any, then the checklist, the core instructions (rendered as elements,
 * never as HTML, without the title they repeat) and the sections an agent
 * loads on demand, folded, with their size. The facts sit beside it.
 */

import { computed } from 'vue'
import type { NoteLink } from '@/api/notesTypes'
import type { Skill } from '@/api/skillTypes'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import { t, tn } from '@/i18n'
import { parseMarkdown, type Block } from '@/utils/notes/markdown'
import PSkillFacts from './PSkillFacts.vue'

interface Props {
  skill: Skill
}

const props = defineProps<Props>()

const LINKS = new Map<string, NoteLink>()

/**
 * Blocks of a Markdown text without a leading top-level heading, which
 * repeats the skill's name.
 */
function body(text: string): Block[] {
  const blocks = parseMarkdown(text)
  const first = blocks[0]

  return first?.type === 'heading' && first.level === 1 ? blocks.slice(1) : blocks
}

const core = computed<Block[]>(() => body(props.skill.instructions))
const sections = computed(() => props.skill.section_bodies.map((section) => ({ ...section, blocks: parseMarkdown(section.body) })))
</script>

<template>
  <div class="p-skill-ov">
    <div class="p-skill-ov__main">
      <section v-if="skill.flags.length" class="p-skill-ov__flags" role="alert">
        <h2>{{ t('skills.overview.flags') }}</h2>
        <p>{{ t('skills.overview.flagsHint') }}</p>
        <ul>
          <li v-for="(flag, index) in skill.flags" :key="index">
            <span class="p-skill-ov__flag-at">{{ t('skills.overview.flagAt', { line: flag.line, location: flag.location }) }} · {{ flag.category }}</span>
            <code>{{ flag.excerpt }}</code>
          </li>
        </ul>
      </section>

      <section v-if="skill.warnings.length" class="p-skill-ov__warnings">
        <h2>{{ t('skills.overview.warnings') }}</h2>
        <ul>
          <li v-for="(warning, index) in skill.warnings" :key="index">{{ warning.message }}</li>
        </ul>
      </section>

      <section v-if="skill.checklist.length" class="p-skill-ov__checklist">
        <h2>{{ t('skills.overview.checklist') }}</h2>
        <ol>
          <li v-for="item in skill.checklist" :key="item.id">
            <span>{{ item.check }}</span>
          </li>
        </ol>
      </section>

      <article class="p-skill-ov__core">
        <PNoteMarkdown :blocks="core" :reveal="false" :links="LINKS" readonly />
      </article>

      <section v-if="sections.length" class="p-skill-ov__sections">
        <h2>{{ t('skills.overview.sections') }}</h2>
        <details v-for="section in sections" :key="section.name">
          <summary>
            <span>{{ section.name }}</span>
            <small>{{ tn('skills.overview.tokens', section.tokens) }}</small>
          </summary>
          <div class="p-skill-ov__section-body">
            <PNoteMarkdown :blocks="section.blocks" :reveal="false" :links="LINKS" readonly />
          </div>
        </details>
      </section>
    </div>

    <PSkillFacts :skill="skill" />
  </div>
</template>

<style scoped>
.p-skill-ov {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 300px;
  gap: 40px;
  align-items: start;
}

@container (max-width: 760px) {
  .p-skill-ov {
    grid-template-columns: minmax(0, 1fr);
  }
}

.p-skill-ov__main {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 28px;
}

.p-skill-ov h2 {
  margin: 0 0 10px;
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-skill-ov__flags {
  padding: 14px 16px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--warn);
}

.p-skill-ov__flags h2 {
  color: var(--warn);
}

.p-skill-ov__flags p {
  margin: 0 0 10px;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-skill-ov__flags ul,
.p-skill-ov__warnings ul {
  display: grid;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-skill-ov__flags li {
  display: grid;
  gap: 4px;
}

.p-skill-ov__flag-at {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-skill-ov__flags code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  white-space: pre-wrap;
  color: var(--fg);
}

.p-skill-ov__warnings li {
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-skill-ov__checklist ol {
  display: grid;
  margin: 0;
  padding: 0;
  list-style: none;
  counter-reset: check;
}

.p-skill-ov__checklist li {
  counter-increment: check;
  display: grid;
  grid-template-columns: 28px minmax(0, 1fr);
  align-items: baseline;
  gap: 10px;
  padding: 9px 0;
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg);
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-skill-ov__checklist li::before {
  content: counter(check);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-skill-ov__core {
  max-width: 760px;
  font-size: var(--t-md);
  line-height: 1.65;
  color: var(--fg);
}

.p-skill-ov__core :deep(.p-md__p),
.p-skill-ov__section-body :deep(.p-md__p) {
  white-space: normal;
}

.p-skill-ov__sections details {
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-skill-ov__sections summary {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  padding: 11px 0;
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
  cursor: pointer;
  list-style: none;
}

.p-skill-ov__sections summary::-webkit-details-marker {
  display: none;
}

.p-skill-ov__sections summary::before {
  content: '';
  flex-shrink: 0;
  width: 6px;
  height: 6px;
  margin-right: 2px;
  border-right: 1.5px solid var(--fg-faint);
  border-bottom: 1.5px solid var(--fg-faint);
  transform: rotate(-45deg) translateY(-2px);
  transition: transform var(--dur) var(--ease);
}

.p-skill-ov__sections details[open] summary::before {
  transform: rotate(45deg) translateY(-2px);
}

.p-skill-ov__sections summary span {
  flex: 1;
}

.p-skill-ov__sections summary small {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-skill-ov__section-body {
  max-width: 760px;
  padding: 0 0 16px 16px;
  font-size: var(--t-md);
  line-height: 1.65;
}

@media (max-width: 899.98px) {
  .p-skill-ov {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
