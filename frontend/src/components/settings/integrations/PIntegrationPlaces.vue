<script setup lang="ts">
/**
 * The Slack channels or Linear teams Phantom may answer in: the list
 * read from the service now, with the ones already allowed ticked.
 * Saving sends the whole selection, which replaces the earlier one. A
 * place that is allowed but no longer listed stays ticked until the user
 * unticks it. Unticking the default team clears the default, which the
 * list says before it is saved.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { integrationsApi } from '@/api/resources'
import type { Integration, IntegrationKind, IntegrationPlace } from '@/api/integrationTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'

interface Props {
  kind:       IntegrationKind
  allowed:    IntegrationPlace[]
  defaultId?: string | null
}

const props = withDefaults(defineProps<Props>(), { defaultId: null })

const emit = defineEmits<{
  saved:  [item: Integration]
  cancel: []
}>()

const ui = useUiStore()

const listed = ref<IntegrationPlace[] | null>(null)
const failure = ref<string | null>(null)
const chosen = ref<string[]>(props.allowed.map((place) => place.id))
const busy = ref<boolean>(false)

const gone = computed<IntegrationPlace[]>(() => props.allowed.filter((place) => !(listed.value ?? []).some((item) => item.id === place.id)))

async function load(): Promise<void> {
  failure.value = null
  listed.value = null

  try {
    listed.value = await integrationsApi.places(props.kind)
  } catch (error) {
    failure.value = error instanceof Error ? error.message : String(error)
  }
}

onMounted(load)

async function save(): Promise<void> {
  busy.value = true

  try {
    const item = await integrationsApi.update(props.kind, { place_ids: chosen.value })

    ui.notify(t('integrations.places.saved'))
    emit('saved', item)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="p-integration-places">
    <p v-if="failure" class="p-integration-places__failure" role="alert">
      {{ t('integrations.places.failed', { error: failure }) }}
      <button type="button" @click="load">{{ t('integrations.retry') }}</button>
    </p>
    <p v-else-if="listed === null" class="p-integration-places__note" role="status">{{ t('integrations.places.loading') }}</p>
    <p v-else-if="!listed.length && !gone.length" class="p-integration-places__note">{{ kind === 'slack' ? t('integrations.places.slackEmpty') : t('integrations.places.linearEmpty') }}</p>

    <ul v-if="listed !== null && (listed.length || gone.length)" :aria-label="kind === 'slack' ? t('integrations.places.slackTitle') : t('integrations.places.linearTitle')">
      <li v-for="place in listed" :key="place.id">
        <label>
          <input v-model="chosen" type="checkbox" :value="place.id" :disabled="busy" />
          <span class="p-integration-places__name">{{ kind === 'slack' ? '#' : '' }}{{ place.name }}</span>
          <small v-if="place.private">{{ t('integrations.places.private') }}</small>
          <small v-if="place.member === false" class="is-warn">{{ t('integrations.places.notMember') }}</small>
          <small v-if="place.id === defaultId" :class="{ 'is-warn': !chosen.includes(place.id) }">{{ chosen.includes(place.id) ? t('integrations.places.isDefault') : t('integrations.places.defaultCleared') }}</small>
        </label>
      </li>
      <li v-for="place in gone" :key="place.id">
        <label>
          <input v-model="chosen" type="checkbox" :value="place.id" :disabled="busy" />
          <span class="p-integration-places__name">{{ kind === 'slack' ? '#' : '' }}{{ place.name }}</span>
          <small class="is-warn">{{ t('integrations.places.gone') }}</small>
        </label>
      </li>
    </ul>

    <div class="p-integration-places__actions">
      <span>{{ t('integrations.places.count', { count: chosen.length }) }}</span>
      <PButton variant="ghost" :disabled="busy" @click="emit('cancel')">{{ t('integrations.cancel') }}</PButton>
      <PButton variant="secondary" :disabled="busy || listed === null" @click="save">{{ t('integrations.places.save') }}</PButton>
    </div>
  </div>
</template>

<style scoped>
.p-integration-places {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  border-radius: var(--r-2);
  background: var(--fill-1);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-integration-places ul {
  display: flex;
  flex-direction: column;
  max-height: 260px;
  margin: 0;
  padding: 0;
  overflow-y: auto;
  list-style: none;
}

.p-integration-places label {
  display: flex;
  align-items: center;
  gap: 8px;
  min-height: 28px;
  font-size: 13px;
  color: var(--fg);
}

.p-integration-places__name {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-integration-places small {
  flex-shrink: 0;
  font-size: 11.5px;
  color: var(--fg-faint);
}

.p-integration-places small.is-warn {
  color: var(--warn);
}

.p-integration-places__note,
.p-integration-places__failure {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-integration-places__failure {
  color: var(--err);
}

.p-integration-places__failure button {
  margin-left: 6px;
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 2px;
}

.p-integration-places__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-integration-places__actions span {
  flex: 1;
  font-size: 12px;
  color: var(--fg-faint);
}
</style>
