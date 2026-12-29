<script setup lang="ts">
/**
 * Connect Claude Code: numbered steps with this machine's real commands
 * (interpreter, script path, backend address) and copy buttons. With a
 * just-issued token the commands hold it; otherwise they show a
 * placeholder and point at creating a token. When the backend runs in
 * WSL the user first says where Claude Code runs (Windows or WSL), and
 * only that side's commands are shown; the choice is remembered as an
 * interface preference. Nothing else is stored.
 */

import { useLocalStorage } from '@vueuse/core'
import { computed, onMounted } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import { t } from '@/i18n'
import { useMcpSwitchStore } from '@/stores/mcpSwitch'
import { useUiStore } from '@/stores/ui'
import { browserOnWindows, claudeCodeSteps, needsSide } from '@/utils/connections/claudeCode'
import './connections.css'

interface Props {
  token?:   string | null
  rotated?: boolean
}

const props = withDefaults(defineProps<Props>(), { token: null, rotated: false })

const emit = defineEmits<{ create: [] }>()

const mcp = useMcpSwitchStore()
const ui = useUiStore()

type Side = 'windows' | 'wsl'

const sides = computed<{ value: Side; label: string }[]>(() => [
  { value: 'windows', label: t('connections.claudeCode.sideWindows') },
  { value: 'wsl',     label: t('connections.claudeCode.sideWsl') },
])

const launcher = computed(() => mcp.state?.launcher ?? null)
const side = useLocalStorage<Side>('phantom.claudeCode.side', browserOnWindows() ? 'windows' : 'wsl')
const choose = computed<boolean>(() => needsSide(launcher.value))

const steps = computed(() => launcher.value
  ? claudeCodeSteps(launcher.value, { token: props.token, enabled: mcp.state?.enabled, windows: side.value === 'windows' })
  : [])

/**
 * Copy a command and say so.
 */
async function copy(text: string, what: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    ui.notify(t('connections.copy.copied', { what }))
  } catch {
    ui.notify(t('connections.copy.failed'), 'danger')
  }
}

onMounted(() => {
  if (!mcp.state) {
    void mcp.load()
  }
})
</script>

<template>
  <section class="p-conn-card p-claude">
    <header class="p-claude__head">
      <div>
        <h3>{{ t('connections.claudeCode.title') }}</h3>
        <p>{{ t('connections.claudeCode.intro') }}</p>
      </div>
      <PButton v-if="!token" variant="secondary" size="sm" @click="emit('create')">{{ t('connections.claudeCode.createToken') }}</PButton>
    </header>

    <p v-if="rotated" class="p-claude__note" role="status">{{ t('connections.claudeCode.rotated') }}</p>
    <p v-if="launcher?.container" class="p-claude__note" role="status">{{ t('connections.claudeCode.container') }}</p>

    <div v-if="choose" class="p-claude__side">
      <div>
        <strong>{{ t('connections.claudeCode.sideTitle') }}</strong>
        <span>{{ t('connections.claudeCode.sideText', { distro: launcher?.wsl_distro ?? '' }) }}</span>
      </div>
      <PSegmented v-model="side" :options="sides" :label="t('connections.claudeCode.sideLabel')" />
    </div>

    <ol class="p-claude__steps">
      <li v-for="(step, index) in steps" :key="step.key" :class="{ 'is-optional': step.optional }">
        <span class="p-claude__num" aria-hidden="true">{{ index + 1 }}</span>
        <div class="p-claude__body">
          <strong>{{ step.title }}<em v-if="step.optional"> {{ t('connections.claudeCode.optional') }}</em></strong>
          <span>{{ step.text }}</span>
          <div v-if="step.command" class="p-claude__command">
            <pre class="p-conn-mono">{{ step.command }}</pre>
            <PButton variant="secondary" size="sm" :aria-label="t('connections.claudeCode.copyAria', { title: step.title })" @click="copy(step.command ?? '', step.title.toLowerCase())">
              <template #icon><PIcon name="copy" :size="13" /></template>
              {{ t('common.actions.copy') }}
            </PButton>
          </div>
        </div>
      </li>
    </ol>

    <p class="p-claude__foot">{{ t('connections.claudeCode.foot') }}</p>
  </section>
</template>

<style scoped>
.p-claude__head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
}

.p-claude__head h3 {
  margin: 0 0 4px;
  font-size: var(--t-md);
  font-weight: 500;
}

.p-claude__head p,
.p-claude__foot {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-muted);
  max-width: 640px;
}

.p-claude__note {
  margin: 0;
  padding: 8px 12px;
  border-radius: var(--r-2);
  background: var(--accent-soft);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-claude__steps {
  display: flex;
  flex-direction: column;
  gap: 14px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-claude__steps li {
  display: flex;
  gap: 12px;
}

.p-claude__num {
  flex-shrink: 0;
  width: 22px;
  height: 22px;
  border-radius: 50%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-claude__body {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.p-claude__body strong {
  font-size: var(--t-base);
  font-weight: 500;
}

.p-claude__body em {
  font-style: normal;
  font-weight: 500;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-claude__body > span {
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-muted);
}

.p-claude__side {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px 20px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-claude__side > div {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1 1 260px;
}

.p-claude__side strong {
  font-size: var(--t-base);
  font-weight: 500;
}

.p-claude__side span {
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-claude__command {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin-top: 2px;
}

.p-claude__command pre {
  flex: 1;
  min-width: 0;
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: var(--t-sm);
  line-height: 1.55;
  white-space: pre-wrap;
  word-break: break-all;
  color: var(--fg);
}
</style>
