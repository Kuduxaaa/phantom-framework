<script setup lang="ts">
/**
 * The ⋯ menu of the message viewer toolbar: line wrapping, line numbers,
 * fold and unfold all, download.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import PMessageDownloadItems from './PMessageDownloadItems.vue'

interface Props {
  facts:       string
  foldable:    boolean
  numbered:    boolean
  downloadUrl: string | null
  canMaskDownload: boolean
}

defineProps<Props>()

const emit = defineEmits<{ foldAll: []; unfoldAll: [] }>()

const wrap = defineModel<boolean>('wrap', { required: true })
const numbers = defineModel<boolean>('numbers', { required: true })
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-message__tool" aria-label="More viewer options" title="More">
        <PIcon name="more" :size="13" />
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="end" :side-offset="6" class="w-60">
      <DropdownMenuLabel v-if="facts">{{ facts }}</DropdownMenuLabel>
      <DropdownMenuCheckboxItem :model-value="wrap" @select.prevent="wrap = !wrap">Wrap long lines</DropdownMenuCheckboxItem>
      <DropdownMenuCheckboxItem v-if="numbered" :model-value="numbers" @select.prevent="numbers = !numbers">
        Line numbers
      </DropdownMenuCheckboxItem>

      <DropdownMenuSeparator v-if="foldable" class="bg-hair" />

      <template v-if="foldable">
        <DropdownMenuItem @select="emit('foldAll')">
          <PIcon name="chevron-right" :size="14" />
          Fold all blocks
        </DropdownMenuItem>
        <DropdownMenuItem @select="emit('unfoldAll')">
          <PIcon name="chevron-down" :size="14" />
          Unfold every block
        </DropdownMenuItem>
      </template>

      <template v-if="downloadUrl">
        <DropdownMenuSeparator class="bg-hair" />

        <DropdownMenuSub>
          <DropdownMenuSubTrigger>
            <PIcon name="external" :size="14" />
            Download body
          </DropdownMenuSubTrigger>
          <DropdownMenuSubContent class="w-60">
            <PMessageDownloadItems :url="downloadUrl" :can-mask="canMaskDownload" />
          </DropdownMenuSubContent>
        </DropdownMenuSub>
      </template>
    </DropdownMenuContent>
  </DropdownMenu>
</template>
