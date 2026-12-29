<script setup lang="ts">
/**
 * Sign-in screen of a workstation reached over the network: it was
 * started with an access token, and this browser has not signed in. The
 * token is sent once; the backend answers with an HttpOnly session
 * cookie, and the page reloads into Phantom.
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PToriiMark from '@/components/atoms/PToriiMark.vue'
import { signIn } from '@/api/access'

const token = ref<string>('')
const error = ref<string | null>(null)
const busy = ref<boolean>(false)
const field = ref<HTMLInputElement | null>(null)

onMounted(() => field.value?.focus())

async function submit(): Promise<void> {
  if (!token.value || busy.value) {
    return
  }

  busy.value = true
  error.value = null

  try {
    const refusal = await signIn(token.value)

    if (refusal === null) {
      window.location.reload()

      return
    }

    error.value = refusal
    token.value = ''
    field.value?.focus()
  } catch {
    error.value = 'Cannot reach the Phantom backend'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <main class="p-signin">
    <form class="p-signin__card" @submit.prevent="submit">
      <PToriiMark class="p-signin__mark" />
      <h1>Sign in to this workstation</h1>
      <p>It was started with an access token. Enter it to continue; the browser keeps a session cookie, not the token.</p>

      <input
        ref="field"
        v-model="token"
        type="password"
        autocomplete="current-password"
        spellcheck="false"
        placeholder="Access token"
        aria-label="Access token"
        :aria-invalid="Boolean(error)"
        aria-describedby="signin-error"
      />

      <p id="signin-error" class="p-signin__error" role="alert">{{ error ?? '' }}</p>

      <PButton variant="accent" size="md" type="submit" :disabled="!token || busy">{{ busy ? 'Signing in…' : 'Sign in' }}</PButton>
    </form>
  </main>
</template>

<style scoped>
.p-signin {
  display: grid;
  min-height: 100vh;
  place-items: center;
  background: var(--bg);
}

.p-signin__card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  width: min(380px, calc(100vw - 32px));
  padding: 28px;
  border-radius: var(--r-3);
  background: var(--surface);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-signin__mark {
  width: 28px;
  height: 28px;
  color: var(--accent);
}

.p-signin h1 {
  margin: 4px 0 0;
  font-family: var(--font-display);
  font-size: var(--t-2xl);
  font-weight: 600;
  letter-spacing: -0.02em;
  color: var(--fg);
}

.p-signin p {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-signin input {
  height: 36px;
  padding: 0 12px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  font-size: var(--t-md);
  color: var(--fg);
}

.p-signin input:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-signin .p-signin__error {
  min-height: 18px;
  color: var(--err);
}
</style>
