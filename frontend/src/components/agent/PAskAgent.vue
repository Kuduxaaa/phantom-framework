<script setup lang="ts">
/**
 * "Ask agent" on an object: ready tasks for it in one menu. A task goes
 * into the composer of the open conversation, which opens beside the
 * page, so the user reads it and sends it. The last item attaches the
 * object alone, for a question of one's own.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useAttachToAgent } from '@/composables/useAttachToAgent'
import { t } from '@/i18n'
import { explainDraft, findingReportDraft, fixDraft, inspectDraft, otherUserDraft, triageDraft, verifyDraft, type TaskDraft } from '@/utils/agent/researchTasks'

interface Props {
  kind:     'finding' | 'flow'
  id:       number
  label:    string
  variant?: 'secondary' | 'ghost'
}

const props = withDefaults(defineProps<Props>(), {
  variant: 'secondary',
})

const agent = useAttachToAgent()

const tasks = computed<{ label: string; draft: () => TaskDraft }[]>(() => {
  const finding = { id: props.id, title: props.label.slice(0, 120) }
  const flow = { id: props.id, label: props.label.slice(0, 120) }

  return props.kind === 'finding'
    ? [
        { label: t('agent.tasks.verify'), draft: () => verifyDraft(finding) },
        { label: t('agent.tasks.triage'), draft: () => triageDraft(finding) },
        { label: t('agent.tasks.report'), draft: () => findingReportDraft(finding) },
        { label: t('agent.tasks.fix'), draft: () => fixDraft(finding) },
      ]
    : [
        { label: t('agent.tasks.explain'), draft: () => explainDraft(flow) },
        { label: t('agent.tasks.inspect'), draft: () => inspectDraft(flow) },
        { label: t('agent.tasks.otherUser'), draft: () => otherUserDraft(flow) },
      ]
})

/**
 * Run once the menu has closed, so the composer keeps the focus.
 */
function later(action: () => void): void {
  window.setTimeout(action, 60)
}
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <PButton :variant="variant" :aria-label="t('agent.tasks.ask')" :title="t('agent.tasks.ask')">
        <template #icon><PIcon name="agent" :size="13" /></template>
        <span class="p-ask-agent__label">{{ t('agent.tasks.ask') }}</span>
      </PButton>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="start" :side-offset="6" class="w-60">
      <DropdownMenuItem v-for="task in tasks" :key="task.label" @select="later(() => agent.start(task.draft()))">{{ task.label }}</DropdownMenuItem>
      <DropdownMenuSeparator />
      <DropdownMenuItem @select="later(() => agent.attach([{ kind, id, label: label.slice(0, 120) }]))">{{ t('agent.tasks.own') }}</DropdownMenuItem>
      <p class="p-ask-agent__note">{{ t('agent.tasks.review') }}</p>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
@container detail-head (max-width: 520px) {
  .p-ask-agent__label {
    display: none;
  }
}

.p-ask-agent__note {
  margin: 0;
  padding: 4px 8px 6px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}
</style>
