<script setup lang="ts">
/**
 * "Connect a browser" card: the proxy address to copy and the three steps
 * to get traffic flowing, the first of which starts or stops capture into
 * the active workspace.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSettingsCard from './PSettingsCard.vue'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const proxy = useProxyStore()
const ui = useUiStore()
const workspace = useWorkspaceStore()

const toggling = ref<boolean>(false)

const address = computed<string>(() => (proxy.status ? `${proxy.status.host}:${proxy.status.port}` : '—'))

const steps = computed(() => [
  {
    done:  proxy.capturingHere,
    title: 'Capture here',
    text:  proxy.capturingHere ? 'Traffic is being recorded.' : 'Start the proxy to record traffic.',
  },
  {
    done:  null,
    title: `Set the browser proxy to ${address.value}`,
    text:  'Use it for both HTTP and HTTPS, or use a proxy extension such as FoxyProxy.',
  },
  {
    done:  null,
    title: 'Trust the Phantom CA',
    text:  'Install the certificate below so HTTPS can be read.',
  },
])

async function copyAddress(): Promise<void> {
  try {
    await navigator.clipboard.writeText(address.value)
    ui.notify('Copied proxy address')
  } catch (error) {
    ui.fail(error)
  }
}

async function toggleCapture(): Promise<void> {
  toggling.value = true

  try {
    await proxy.togglePause()
  } catch (error) {
    ui.fail(error)
  } finally {
    toggling.value = false
  }
}
</script>

<template>
  <PSettingsCard icon="globe" title="Connect a browser" text="Three steps and the history starts filling in.">
    <div class="p-settings-connect__address">
      <div>
        <span class="p-settings-connect__caption">Proxy address</span>
        <span class="p-settings-connect__value">{{ address }}</span>
      </div>

      <PButton size="sm" variant="secondary" @click="copyAddress">
        <template #icon><PIcon name="copy" :size="12" /></template>Copy
      </PButton>
    </div>

    <ol class="p-settings-connect__steps">
      <li v-for="(item, index) in steps" :key="item.title" :class="{ 'is-done': item.done }">
        <span class="p-settings-connect__step">
          <PIcon v-if="item.done" name="check" :size="12" />
          <template v-else>{{ index + 1 }}</template>
        </span>

        <div>
          <strong>{{ item.title }}</strong>
          <p>{{ item.text }}</p>
        </div>

        <PButton
          v-if="index === 0"
          size="sm"
          :variant="proxy.capturingHere ? 'ghost' : 'accent'"
          :disabled="toggling || !workspace.current"
          @click="toggleCapture"
        >
          {{ proxy.capturingHere ? 'Stop' : 'Start capture' }}
        </PButton>
      </li>
    </ol>
  </PSettingsCard>
</template>

<style scoped>
.p-settings-connect__address {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 14px 14px 14px 18px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-settings-connect__address > div {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.p-settings-connect__caption {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-settings-connect__value {
  font-family: var(--font-mono);
  font-size: var(--t-xl);
  color: var(--fg);
}

.p-settings-connect__steps {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-settings-connect__steps li {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 10px 6px;
  border-radius: var(--r-2);
}

.p-settings-connect__steps li > div {
  flex: 1;
  min-width: 0;
}

.p-settings-connect__steps strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-settings-connect__steps p {
  margin: 2px 0 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-settings-connect__step {
  width: 24px;
  height: 24px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1px var(--line-strong);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
  transition:
    background-color var(--dur) var(--ease),
    color var(--dur) var(--ease);
}

.is-done .p-settings-connect__step {
  background: color-mix(in srgb, var(--ok) 16%, transparent);
  box-shadow: none;
  color: var(--ok);
}
</style>
