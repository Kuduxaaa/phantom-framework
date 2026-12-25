<script setup lang="ts">
/**
 * The dialog for creating and managing things (workspaces, targets, scans,
 * findings, reports, imports): one card in the middle of the window, as
 * tall as its content. Title and an optional line of description on top,
 * a body that scrolls when it has to, and the actions at the bottom
 * right. The workspace behind it is dimmed. It closes on Escape, the
 * close button, a footer action or a click on the dimmed backdrop (a
 * press that starts on the backdrop, so a drag that ends there does not
 * count).
 *
 * Sizes: `md` for forms, `wide` for forms with choices side by side, `lg` for pickers and documents.
 *
 * The body may use `.p-composer-section` (a titled group) and
 * `.p-composer-row` (fields side by side, stacked when the dialog is
 * narrow) from `composer-content.css`.
 *
 * `error` says why an action was refused, between the body and the
 * actions, so it is in view however far the body is scrolled.
 *
 * Two-way bound via `v-model:open`; the default slot is the body, the
 * `icon` slot puts a picture beside the title, the `actions` slot sits
 * beside the close button and the `footer` slot gets a `close` function.
 */

import { ref, toRef } from 'vue'
import { DialogClose, DialogContent, DialogDescription, DialogPortal, DialogRoot, DialogTitle } from 'reka-ui'
import { useReturnFocus } from '@/composables/useReturnFocus'
import PIcon from '../atoms/PIcon.vue'
import { t } from '@/i18n'
import './composer-content.css'

interface Props {
  open:         boolean
  title:        string
  description?: string
  size?:        'md' | 'wide' | 'lg'
  error?:       string
}

const props = withDefaults(defineProps<Props>(), { description: undefined, size: 'md', error: '' })

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const { restore } = useReturnFocus(toRef(props, 'open'))

const pressed = ref<boolean>(false)

function close(): void {
  emit('update:open', false)
}

/**
 * On open, focus the field marked `autofocus` (the browser ignores the
 * attribute on content inserted later), else the first field of the
 * body; a dialog without fields takes focus itself, so the close button
 * never opens with a focus ring.
 */
function focusFirst(event: Event): void {
  const content = event.target as HTMLElement | null
  const field   = content?.querySelector<HTMLElement>('[autofocus]')
    ?? content?.querySelector<HTMLElement>('.p-dialog__body :is(input, textarea, select, [contenteditable="true"]):not(:disabled)')

  const target  = field ?? content

  event.preventDefault()
  target?.focus()
}

/**
 * Close on a click whose press also began on the backdrop.
 */
function backdrop(): void {
  if (pressed.value) {
    close()
  }

  pressed.value = false
}
</script>

<template>
  <DialogRoot :open="open" :modal="false" @update:open="(value: boolean) => emit('update:open', value)">
    <DialogPortal>
      <Transition name="p-dialog-shade">
        <div v-if="open" class="p-dialog-shade" aria-hidden="true" @pointerdown.self="pressed = true" @click.self="backdrop" />
      </Transition>

      <DialogContent class="p-dialog" :class="`is-${size}`" @interact-outside.prevent @open-auto-focus="focusFirst" @close-auto-focus="restore">
        <header class="p-dialog__head">
          <span v-if="$slots.icon" class="p-dialog__icon" aria-hidden="true">
            <slot name="icon" />
          </span>

          <div class="p-dialog__text">
            <DialogTitle class="p-dialog__title">{{ title }}</DialogTitle>
            <DialogDescription v-if="description" class="p-dialog__description">{{ description }}</DialogDescription>
          </div>

          <div v-if="$slots.actions" class="p-dialog__aside">
            <slot name="actions" />
          </div>

          <DialogClose class="p-dialog__close" :aria-label="t('shell.composer.close')">
            <PIcon name="close" :size="15" />
          </DialogClose>
        </header>

        <div class="p-dialog__body">
          <slot />
        </div>

        <p v-if="error" class="p-dialog__error" role="alert">{{ error }}</p>

        <footer v-if="$slots.footer" class="p-dialog__footer">
          <slot name="footer" :close="close" />
        </footer>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>

<style scoped src="./composer.css"></style>
