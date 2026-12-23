<script setup lang="ts">
/**
 * No agent works in this vault yet: the two ways to get one, said
 * plainly. Phantom talks to a model itself through a provider, or an
 * external agent connects with a token.
 */

import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PToriiMark from '@/components/atoms/PToriiMark.vue'
import { t } from '@/i18n'

interface Props {
  compact?: boolean
}

withDefaults(defineProps<Props>(), {
  compact: false,
})

const router = useRouter()
</script>

<template>
  <section class="p-agent-empty" :class="{ 'is-compact': compact }">
    <PToriiMark v-if="!compact" :size="34" class="p-agent-empty__mark" />
    <h2>{{ t('agent.empty.title') }}</h2>
    <p>{{ t('agent.empty.body') }}</p>

    <ul class="p-agent-empty__ways">
      <li>
        <strong>{{ t('agent.empty.provider') }}</strong>
        <span>{{ t('agent.empty.providerBody') }}</span>
        <PButton variant="primary" size="sm" @click="router.push({ path: '/settings', query: { section: 'providers' } })">{{ t('agent.empty.addProvider') }}</PButton>
      </li>
      <li>
        <strong>{{ t('agent.empty.connect') }}</strong>
        <span>{{ t('agent.empty.connectBody') }}</span>
        <PButton variant="secondary" size="sm" @click="router.push({ path: '/settings', query: { section: 'tokens', new: '1' } })">{{ t('agent.empty.createToken') }}</PButton>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.p-agent-empty {
  width: 100%;
  max-width: 560px;
  margin: 12vh auto 0;
  padding: 0 28px;
  animation: p-agent-empty-in var(--dur-slow) var(--ease-out);
}

.p-agent-empty.is-compact {
  margin-top: 32px;
  padding: 0 18px;
}

.p-agent-empty__mark {
  display: block;
  margin: 0 auto 18px;
}

.p-agent-empty h2 {
  margin: 0;
  font-size: 26px;
  font-weight: 600;
  letter-spacing: -0.03em;
  text-align: center;
  color: var(--fg);
}

.p-agent-empty:not(.is-compact) > p {
  text-align: center;
}

.p-agent-empty.is-compact h2 {
  text-align: left;
  font-size: 17px;
}

.p-agent-empty p {
  margin: 8px 0 0;
  font-size: 13.5px;
  line-height: 1.6;
  color: var(--fg-subtle);
}

.p-agent-empty__ways {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin: 24px 0 0;
  padding: 0;
  list-style: none;
}

.p-agent-empty__ways li {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  padding: 16px 18px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-agent-empty__ways strong {
  font-size: 13.5px;
  color: var(--fg);
}

.p-agent-empty__ways :deep(.p-button) {
  margin-top: 6px;
}

.p-agent-empty__ways span {
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-subtle);
}

@keyframes p-agent-empty-in {
  from {
    opacity: 0;
    transform: translateY(6px);
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-agent-empty {
    animation: none;
  }
}
</style>
