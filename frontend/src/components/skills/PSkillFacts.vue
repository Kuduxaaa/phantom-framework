<script setup lang="ts">
/**
 * The facts of a skill, beside its text: where it is offered (modules,
 * objects and their states, technologies), the grants it expects (in the
 * words of the permission matrix; a skill grants nothing), the
 * capabilities it works with, its dependencies with their state, the
 * references it makes, its settings and its provenance.
 */

import { computed } from 'vue'
import type { Skill } from '@/api/skillTypes'
import { t } from '@/i18n'
import { cellLabel, RESOURCES, type ResourceKey } from '@/utils/connections/grants'

interface Props {
  skill: Skill
}

const props = defineProps<Props>()

const ORIGINS = ['builtin', 'user', 'agent', 'import'] as const

const applies = computed(() => props.skill.applies_to)

const empty = computed<boolean>(() =>
  !applies.value.modules?.length && !applies.value.objects?.length && !applies.value.technologies?.length)

const grants = computed(() => props.skill.requires_grants.map((grant) => {
  const [resource = '', action = ''] = grant.split('.')

  return {
    grant,
    label: (RESOURCES as readonly string[]).includes(resource) && action ? cellLabel(resource as ResourceKey, action) : grant,
  }
}))

const capabilities = computed(() => {
  const known = new Map(props.skill.checks.capabilities.map((check) => [check.id, check]))

  return props.skill.compatible_with.map((id) => ({ id, label: known.get(id)?.label ?? null, known: known.get(id)?.known ?? false }))
})

const dependencies = computed(() => {
  const checked = new Map(props.skill.checks.dependencies.map((check) => [check.id, check]))

  return props.skill.depends_on.map((dependency) => ({ ...dependency, status: checked.get(dependency.id)?.status ?? 'ok' }))
})

const config = computed(() => Object.entries(props.skill.config))

const provenance = computed(() => {
  const source = props.skill.provenance
  const origin = (ORIGINS as readonly string[]).includes(source.origin) ? t(`skills.origin.${source.origin as (typeof ORIGINS)[number]}`) : source.origin

  return [
    { label: t('skills.facts.author'),      value: source.author },
    { label: t('skills.facts.origin'),      value: origin },
    { label: t('skills.facts.license'),     value: source.license },
    { label: t('skills.facts.attribution'), value: source.attribution },
    { label: t('skills.facts.source'),      value: source.source },
    { label: t('skills.facts.changes'),     value: source.changes },
  ].filter((row) => row.value)
})
</script>

<template>
  <aside class="p-skill-facts">
    <section>
      <h2>{{ t('skills.facts.appliesTo') }}</h2>
      <p v-if="empty" class="p-skill-facts__quiet">{{ t('skills.facts.everywhere') }}</p>

      <dl v-else>
        <template v-if="applies.modules?.length">
          <dt>{{ t('skills.facts.modules') }}</dt>
          <dd class="p-skill-facts__chips"><span v-for="module in applies.modules" :key="module">{{ module }}</span></dd>
        </template>

        <template v-if="applies.objects?.length">
          <dt>{{ t('skills.facts.objects') }}</dt>
          <dd>
            <ul class="p-skill-facts__list">
              <li v-for="rule in applies.objects" :key="rule.kind">
                <code>{{ rule.kind }}</code>
                <span>{{ rule.status.length ? rule.status.join(', ') : t('skills.facts.anyState') }}</span>
              </li>
            </ul>
          </dd>
        </template>

        <template v-if="applies.technologies?.length">
          <dt>{{ t('skills.facts.technologies') }}</dt>
          <dd class="p-skill-facts__chips"><span v-for="tech in applies.technologies" :key="tech">{{ tech }}</span></dd>
        </template>
      </dl>
    </section>

    <section v-if="grants.length">
      <h2>{{ t('skills.facts.needs') }}</h2>
      <ul class="p-skill-facts__list">
        <li v-for="item in grants" :key="item.grant">
          <span>{{ item.label }}</span>
          <code>{{ item.grant }}</code>
        </li>
      </ul>
      <p class="p-skill-facts__quiet">{{ t('skills.facts.needsHint') }}</p>
    </section>

    <section v-if="capabilities.length">
      <h2>{{ t('skills.facts.worksWith') }}</h2>
      <ul class="p-skill-facts__list">
        <li v-for="item in capabilities" :key="item.id" :class="{ 'is-unknown': !item.known }">
          <span>{{ item.label ?? t('skills.facts.unknown') }}</span>
          <code>{{ item.id }}</code>
        </li>
      </ul>
    </section>

    <section v-if="dependencies.length">
      <h2>{{ t('skills.facts.dependsOn') }}</h2>
      <ul class="p-skill-facts__list">
        <li v-for="item in dependencies" :key="item.id" :class="{ 'is-bad': item.status !== 'ok' }">
          <code>{{ item.id }} {{ item.version ?? '' }}</code>
          <span>{{ t(`skills.dependency.${item.status}`) }}</span>
        </li>
      </ul>
    </section>

    <section v-if="skill.references.length">
      <h2>{{ t('skills.facts.references') }}</h2>
      <ul class="p-skill-facts__list">
        <li v-for="item in skill.references" :key="`${item.kind}:${item.id}`" :class="{ 'is-bad': item.exists === false }">
          <span>{{ item.visible ? (item.label ?? item.id) : t('skills.facts.hidden') }}</span>
          <code>{{ item.kind }}:{{ item.id }}<template v-if="item.exists === false"> · {{ t('skills.facts.notFound') }}</template></code>
        </li>
      </ul>
    </section>

    <section v-if="config.length">
      <h2>{{ t('skills.facts.config') }}</h2>
      <ul class="p-skill-facts__list">
        <li v-for="[name, field] in config" :key="name">
          <code>{{ name }}</code>
          <span>{{ field.description ?? field.type }}</span>
          <small v-if="field.default !== undefined">{{ t('skills.facts.defaultValue', { value: String(field.default) }) }}</small>
        </li>
      </ul>
    </section>

    <section>
      <h2>{{ t('skills.facts.provenance') }}</h2>
      <dl class="p-skill-facts__pairs">
        <template v-for="row in provenance" :key="row.label">
          <dt>{{ row.label }}</dt>
          <dd>{{ row.value }}</dd>
        </template>
      </dl>
    </section>
  </aside>
</template>

<style scoped>
.p-skill-facts {
  display: flex;
  flex-direction: column;
  gap: 24px;
  min-width: 0;
}

.p-skill-facts h2 {
  margin: 0 0 8px;
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-skill-facts dl {
  display: grid;
  gap: 6px;
  margin: 0;
}

.p-skill-facts dt {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-skill-facts dd {
  margin: 0 0 6px;
}

.p-skill-facts__chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.p-skill-facts__chips span {
  padding: 2px 7px;
  border-radius: var(--r-1);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line-soft);
}

.p-skill-facts__list {
  display: grid;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-skill-facts__list li {
  display: flex;
  flex-direction: column;
  gap: 1px;
  padding: 5px 0;
  font-size: var(--t-base);
  line-height: 1.4;
  color: var(--fg);
}

.p-skill-facts__list code {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-skill-facts__list small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-skill-facts__list li.is-unknown span {
  color: var(--fg-subtle);
  font-style: italic;
}

.p-skill-facts__list li.is-bad span,
.p-skill-facts__list li.is-bad code {
  color: var(--warn);
}

.p-skill-facts__quiet {
  margin: 6px 0 0;
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-skill-facts__pairs {
  grid-template-columns: auto minmax(0, 1fr);
  column-gap: 14px;
  row-gap: 6px;
}

.p-skill-facts__pairs dd {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg);
  overflow-wrap: anywhere;
}
</style>
