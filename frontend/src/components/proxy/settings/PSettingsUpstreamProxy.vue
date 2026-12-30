<script setup lang="ts">
/**
 * Upstream proxy card: send research traffic (the proxy's connections
 * to sites, replay, Repeater, Intruder and scans) through another HTTP or
 * SOCKS5 proxy, with optional credentials and hosts that go directly.
 * Loopback addresses always go directly. The password is write-only: the
 * backend keeps it encrypted and only says whether one is saved. "Test"
 * opens a tunnel to example.com through the saved proxy.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PSettingsCard from './PSettingsCard.vue'
import { proxyApi } from '@/api/resources'
import type { UpstreamProxySettings, UpstreamProxyTest } from '@/api/proxyTypes'
import { useUiStore } from '@/stores/ui'

const TEXT = [
  'Send research traffic through another proxy: another intercepting proxy, a corporate proxy,',
  'Tor or an SSH tunnel. It covers the proxy, replay, Repeater, Intruder and scans; loopback',
  'addresses always go directly.',
].join(' ')

const ui = useUiStore()

const saved = ref<UpstreamProxySettings | null>(null)
const enabled = ref<boolean>(false)
const url = ref<string>('')
const username = ref<string>('')
const password = ref<string>('')
const bypass = ref<string>('')
const busy = ref<boolean>(false)
const result = ref<UpstreamProxyTest | null>(null)

const patterns = computed<string[]>(() => bypass.value.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean))

const dirty = computed<boolean>(() => {
  const current = saved.value

  if (!current) {
    return false
  }

  return enabled.value !== current.enabled
    || url.value.trim() !== current.url
    || (username.value.trim() || null) !== current.username
    || password.value !== ''
    || patterns.value.join(',') !== current.bypass.join(',')
})

const socksPlain = computed<boolean>(() => enabled.value && url.value.trim().toLowerCase().startsWith('socks'))

function adopt(value: UpstreamProxySettings): void {
  saved.value = value
  enabled.value = value.enabled
  url.value = value.url
  username.value = value.username ?? ''
  password.value = ''
  bypass.value = value.bypass.join(', ')
}

onMounted(async () => {
  try {
    adopt(await proxyApi.upstream())
  } catch (error) {
    ui.fail(error)
  }
})

async function save(clearPassword = false): Promise<void> {
  busy.value = true
  result.value = null

  try {
    adopt(await proxyApi.saveUpstream({
      enabled:  enabled.value,
      url:      url.value.trim(),
      username: username.value.trim() || null,
      password: clearPassword ? '' : password.value || null,
      bypass:   patterns.value,
    }))
    ui.notify(enabled.value ? 'Research traffic now goes through the upstream proxy' : 'Upstream proxy saved, off')
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function test(): Promise<void> {
  busy.value = true

  try {
    result.value = await proxyApi.testUpstream()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <PSettingsCard icon="globe" title="Upstream proxy" :text="TEXT">
    <div v-if="saved" class="p-upstream">
      <label class="p-upstream__switch">
        <PToggle v-model="enabled" aria-label="Use the upstream proxy" />
        <span>Send research traffic through it</span>
      </label>

      <PFormField label="Address" hint="http://host:port, https://host:port or socks5://host:port">
        <PInput v-model="url" mono placeholder="http://127.0.0.1:8081" aria-label="Upstream proxy address" />
      </PFormField>

      <div class="p-upstream__row">
        <PFormField label="User name" hint="Optional">
          <PInput v-model="username" aria-label="Upstream proxy user name" />
        </PFormField>

        <PFormField label="Password" :hint="saved?.has_password ? 'Saved · leave empty to keep it' : 'Optional'">
          <PInput v-model="password" type="password" aria-label="Upstream proxy password" />
        </PFormField>
      </div>

      <PFormField label="Go directly to" hint="Host patterns, comma or space separated: *.internal, 10.*, intranet.example.com">
        <PInput v-model="bypass" mono aria-label="Hosts that bypass the upstream proxy" />
      </PFormField>

      <p v-if="socksPlain" class="p-upstream__note">
        Through SOCKS, browser traffic over plain http:// cannot be relayed by Phantom's proxy and is refused with an explanation; HTTPS, replay, Repeater, Intruder and scans work.
      </p>

      <p v-if="result" class="p-upstream__result" :class="result.ok ? 'is-ok' : 'is-error'" role="status">
        {{ result.message }}<template v-if="result.ok"> · {{ result.elapsed_ms }} ms</template>
      </p>

      <div class="p-upstream__actions">
        <PButton variant="ghost" size="sm" :disabled="busy || dirty || !saved?.url" @click="test">Test</PButton>
        <PButton v-if="saved?.has_password" variant="ghost" size="sm" :disabled="busy" @click="save(true)">Forget password</PButton>
        <PButton variant="accent" size="sm" :disabled="busy || !dirty" @click="save()">{{ busy ? 'Saving…' : 'Save' }}</PButton>
      </div>
    </div>
  </PSettingsCard>
</template>

<style scoped>
.p-upstream {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.p-upstream__switch {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  font-size: 13px;
  color: var(--fg);
}

.p-upstream :deep(.p-input) {
  height: 38px;
  border: 0;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  font-size: 12.5px;
  transition: box-shadow var(--dur-fast) var(--ease);
}

.p-upstream :deep(.p-input:focus) {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-upstream :deep(.p-form-field__hint) {
  font-size: 12px;
}

.p-upstream__row {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.p-upstream__note,
.p-upstream__result {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  line-height: 1.5;
}

.p-upstream__note {
  background: var(--bg-sunken);
  color: var(--fg-subtle);
}

.p-upstream__result.is-ok {
  background: color-mix(in srgb, var(--ok) 10%, transparent);
  color: var(--ok);
}

.p-upstream__result.is-error {
  background: color-mix(in srgb, var(--err) 10%, transparent);
  color: var(--err);
}

.p-upstream__actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 8px;
}

@media (max-width: 639.98px) {
  .p-upstream__row {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
