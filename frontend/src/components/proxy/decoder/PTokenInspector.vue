<script setup lang="ts">
/**
 * Token Inspector: a JWT's validity, claims, header and signature, read
 * entirely in the browser. The signature is shown, never verified, and no
 * secret is guessed; an encrypted token (JWE) shows its header only.
 */

import { computed } from 'vue'
import PTokenClaims from './PTokenClaims.vue'
import PTokenStatus from './PTokenStatus.vue'
import { useDecoderStore } from '@/stores/decoder'
import { parseToken, type Token } from '@/utils/decoder/jwt'

const store = useDecoderStore()

const parsed = computed<{ token: Token | null; error: string | null }>(() => {
  if (!store.tokenText.trim()) {
    return { token: null, error: null }
  }

  try {
    return { token: parseToken(store.tokenText), error: null }
  } catch (error) {
    return { token: null, error: error instanceof Error ? error.message : String(error) }
  }
})

function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2)
}
</script>

<template>
  <div class="p-token">
    <section class="p-token__input">
      <label for="p-token-input">Token</label>
      <textarea id="p-token-input" v-model="store.tokenText" rows="3" spellcheck="false" autocomplete="off" placeholder="Paste a JWT (a leading Bearer is fine)" />
    </section>

    <p v-if="parsed.error" class="p-token__error">{{ parsed.error }}</p>

    <template v-else-if="parsed.token?.kind === 'jws'">
      <PTokenStatus :header="parsed.token.header" :payload="parsed.token.payload" />

      <section class="p-token__card">
        <h3>Claims</h3>
        <PTokenClaims :payload="parsed.token.payload" />
      </section>

      <div class="p-token__grid">
        <section class="p-token__card">
          <h3>Header</h3>
          <pre>{{ pretty(parsed.token.header) }}</pre>
        </section>

        <section class="p-token__card">
          <h3>Signature <span>not verified</span></h3>
          <pre class="is-signature">{{ parsed.token.signature || '(empty)' }}</pre>
        </section>
      </div>
    </template>

    <template v-else-if="parsed.token?.kind === 'jwe'">
      <p class="p-token__note">Encrypted token (JWE): only the header can be read without the key.</p>
      <section class="p-token__card">
        <h3>Header</h3>
        <pre>{{ pretty(parsed.token.header) }}</pre>
      </section>
    </template>

    <p v-else class="p-token__note">Paste a token, or select one in any request and choose Send to Decoder.</p>
  </div>
</template>

<style scoped>
.p-token {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.p-token__input {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-token__input label,
.p-token__card h3 {
  margin: 0;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-token__card h3 span {
  margin-left: 6px;
  letter-spacing: 0;
  text-transform: none;
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-token__input textarea {
  padding: 10px 12px;
  border: 0;
  border-radius: var(--r-3);
  outline: none;
  resize: vertical;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.55;
  word-break: break-all;
  color: var(--fg);
}

.p-token__input textarea:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-token__card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
  padding: 14px 16px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-token__card pre {
  margin: 0;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.6;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--fg-muted);
}

.p-token__card pre.is-signature {
  color: var(--fg-subtle);
}

.p-token__grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 14px;
}

.p-token__error {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

.p-token__note {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
