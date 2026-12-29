<script setup lang="ts">
/**
 * Preview mode of the message viewer. Standalone images report their
 * natural dimensions. Captured HTML is rendered as a static document in
 * a sandboxed frame.
 */

import { computed } from 'vue'
import { offlinePreview } from '@/utils/viewer/offlinePreview'

interface Props {
  isImage:     boolean
  imageSource: string
  html:        string
}

const props = defineProps<Props>()
const doc = computed(() => offlinePreview(props.html))

const emit = defineEmits<{ dimensions: [value: string] }>()

function onLoad(event: Event): void {
  const image = event.target as HTMLImageElement

  emit('dimensions', `${image.naturalWidth} × ${image.naturalHeight} px`)
}
</script>

<template>
  <div class="p-message__preview" :class="{ 'is-html': !isImage }">
    <img v-if="isImage" :src="imageSource" alt="Response image preview" class="p-message__image" @load="onLoad" />
    <template v-else>
      <p class="p-message__offline">Offline preview · External assets and links are disabled.</p>
      <iframe
        class="p-message__frame"
        sandbox=""
        referrerpolicy="no-referrer"
        :srcdoc="doc"
        title="Offline HTML preview"
      />
    </template>
  </div>
</template>

<style scoped>
.p-message__preview {
  flex: 1;
  min-height: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  overflow: auto;
  background:
    repeating-conic-gradient(var(--checker) 0 25%, transparent 0 50%) 0 0 / 16px 16px;
}

.p-message__preview.is-html {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  grid-template-rows: auto minmax(0, 1fr);
  align-items: stretch;
  gap: 8px;
  background: var(--bg-sunken);
}

.p-message__offline {
  margin: 0;
  color: var(--fg-muted);
  font-size: var(--t-sm);
}

.p-message__image {
  max-width: 100%;
  max-height: 100%;
  object-fit: contain;
  border-radius: var(--r-1);
}

.p-message__frame {
  width: 100%;
  height: 100%;
  border: 0;
  border-radius: var(--r-2);
  background: #fff;
}
</style>
