<script setup lang="ts">
/**
 * The research browser: opens it as a window on this machine, lists its
 * sessions and every step taken in them. The live view, for watching an
 * agent or driving a browser without a window, opens in a window of its
 * own (`/browser/live`).
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { driveApi } from '@/api/resources'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PBrowserSeats from '@/components/browser/PBrowserSeats.vue'
import PBrowserSessions from '@/components/browser/PBrowserSessions.vue'
import PBrowserSteps from '@/components/browser/PBrowserSteps.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { useBrowserDriveStore } from '@/stores/browserDrive'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const drive = useBrowserDriveStore()
const proxy = useProxyStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()
const router = useRouter()

const busy = ref<boolean>(false)

const main = computed(() => drive.drive.sessions[0] ?? null)
const hint = computed<string | undefined>(() => {
  if (!drive.drive.running) {
    return undefined
  }

  return drive.drive.windowed ? 'It is open on your screen. Everything it does lands in History.' : 'It runs without a window here. Watch it in the live view.'
})

const opensWhere = computed<string>(() => (drive.drive.windowed
  ? 'A real browser opens on your screen, with its own profile.'
  : 'A real browser runs here, with its own profile, shown in the live view.'))

async function act(action: () => Promise<unknown>, said?: string): Promise<void> {
  busy.value = true

  try {
    await action()

    if (said) {
      ui.notify(said)
    }
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

/**
 * Open the live view in its own window, or bring that window forward.
 */
function live(name = 'main'): void {
  const { href } = router.resolve({ name: 'browser-live', params: { session: name === 'main' ? '' : name } })
  const opened = window.open(href, 'phantom-browser-live', 'popup,width=1240,height=860')

  if (opened) {
    opened.focus()
  } else {
    ui.notify('Your browser stopped the new window. Allow pop-ups for Phantom and try again.')
  }
}

function saveAccount(): void {
  if (main.value && workspace.ready) {
    const input = main.value.profile_id !== null ? {} : { name: 'Browser sign-in' }

    void act(() => driveApi.saveAccount('main', input), 'Saved. Scans, Repeater and access checks can use this sign-in now.')
  }
}
</script>

<template>
  <PMainPanel>
    <div v-if="drive.ready && workspace.current" class="p-page">
      <div class="p-page__body p-bview">
        <PPageHead title="Browser" :hint="hint">
          <template v-if="drive.drive.running">
            <PMoreMenu>
              <DropdownMenuItem @select="saveAccount">Save this sign-in as an account</DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem @select="act(drive.quit)">Close the browser</DropdownMenuItem>
            </PMoreMenu>
            <PButton :variant="drive.drive.windowed ? 'secondary' : 'primary'" size="md" @click="live()"><template #icon><PIcon name="external" :size="14" /></template>Live view</PButton>
          </template>
        </PPageHead>

        <section v-if="!drive.drive.running" class="p-bview__closed">
          <span class="p-bview__glyph"><PIcon name="browser" :size="26" /></span>
          <h2>One browser, two pairs of hands</h2>
          <p>{{ opensWhere }} Look around yourself — your own browsing goes straight to History — or let the agent click through the app while you watch: it stays in scope, and asks before it submits, deletes or pays for anything.</p>
          <PButton variant="primary" size="md" :disabled="busy" @click="act(drive.launch)">{{ proxy.capturingHere ? 'Open the browser' : 'Start capture and open it' }}</PButton>
        </section>

        <template v-else>
          <section>
            <header class="p-bview__head"><h2>Sessions</h2><PBrowserSessions only-add /></header>
            <PBrowserSeats @watch="live" />
          </section>
        </template>

        <section v-if="workspace.ready && (drive.drive.running || drive.steps.length)" class="p-bview__steps">
          <header class="p-bview__head"><h2>What happened</h2></header>
          <PBrowserSteps v-if="drive.steps.length" :steps="drive.steps" />
          <p v-else>Every page the agent opens and button it presses shows up here, with the requests it caused. Your own browsing goes straight to History.</p>
        </section>
      </div>
    </div>
    <div v-else class="p-page" role="status" aria-busy="true" aria-label="Loading" />
  </PMainPanel>
</template>

<style scoped>
.p-bview {
  --page-width: 860px;
}

.p-bview__closed {
  display: flex;
  flex-direction: column;
  align-items: center;
  max-width: 460px;
  margin: 9vh auto 5vh;
  text-align: center;
}

.p-bview__glyph {
  width: 60px;
  height: 60px;
  display: grid;
  place-items: center;
  border-radius: 18px;
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-bview__closed h2 {
  margin: 22px 0 0;
  font-size: 19px;
  font-weight: 500;
  letter-spacing: -0.015em;
}

.p-bview__closed p {
  margin: 8px 0 22px;
  font-size: 14px;
  line-height: 1.6;
  color: var(--fg-subtle);
}

.p-bview__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  height: 36px;
}

.p-bview__head h2 {
  margin: 0;
  font-size: 13px;
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-bview__steps {
  margin-top: 16px;
}

.p-bview__steps > :deep(.p-steps) {
  margin-inline: -8px;
}

.p-bview__steps > p {
  max-width: 56ch;
  margin: 4px 0 0;
  font-size: 13.5px;
  line-height: 1.55;
  color: var(--fg-faint);
}
</style>
