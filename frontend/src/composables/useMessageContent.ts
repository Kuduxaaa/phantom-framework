/**
 * Everything the message viewer derives from one HTTP message: the body
 * bytes and content type, its language and pretty form, the modes that
 * make sense for it, the highlighted and marked tokens, and the secret
 * masking state.
 *
 * The chosen mode is remembered as an interface preference. Secrets are
 * masked unless `reveal` is on (one switch for every viewer, until it is
 * turned off or the tab is closed); the bound text and captured bytes are
 * never changed.
 */

import { useLocalStorage, useSessionStorage } from '@vueuse/core'
import { computed, ref, type Ref } from 'vue'
import type { MessageBody } from '@/api/types'
import { useUiStore } from '@/stores/ui'
import { applyMarks } from '@/utils/marks'
import { findFormSecrets, findSecrets, maskPieces, maskText, mergeSpans, type SecretSpan } from '@/utils/secrets'
import { paramRows } from '@/utils/viewer/fields'
import { boundaryOf } from '@/utils/viewer/multipart'
import {
  detectLanguage,
  hexDump,
  prettyForm,
  prettyJson,
  prettyMarkup,
  tokenizeBody,
  tokenizeMessage,
  type Token,
} from '@/utils/httpSyntax'

export type MessageMode = 'pretty' | 'raw' | 'headers' | 'params' | 'multipart' | 'hex' | 'preview'

export interface MessageSource {
  head:     string
  body:     MessageBody | null
  mime:     string | null
  editable: boolean
  marks:    string[]
}

export const MODE_LABELS: Record<MessageMode, string> = {
  pretty:    'Pretty',
  raw:       'Raw',
  headers:   'Headers',
  params:    'Params',
  multipart: 'Parts',
  hex:       'Hex',
  preview:   'Preview',
}

/**
 * Derive the viewer state for `source` (usually the component props). In
 * editable mode the raw text is `model`, the bound editor text.
 */
export function useMessageContent(source: MessageSource, model: Ref<string>) {
  const ui = useUiStore()

  const preferred = useLocalStorage<MessageMode>('phantom.viewer.mode', 'pretty')

  const reveal = useSessionStorage<boolean>('phantom.viewer.reveal', false)

  const contentType = computed<string>(() => {
    if (source.body?.mime) {
      return source.body.mime
    }

    if (source.mime) {
      return source.mime
    }

    return source.head.match(/^content-type:\s*([^\r\n;]+)/im)?.[1]?.trim().toLowerCase() ?? ''
  })

  const bytes = computed<Uint8Array>(() => {
    const body = source.body

    if (!body?.content) {
      return new Uint8Array()
    }

    if (body.encoding === 'base64') {
      return Uint8Array.from(atob(body.content), (char) => char.charCodeAt(0))
    }

    return new TextEncoder().encode(body.content)
  })

  const isBinary = computed<boolean>(() => source.body?.encoding === 'base64')

  const bodyText = computed<string>(() => (source.body && !isBinary.value ? source.body.content : ''))

  const language = computed(() => detectLanguage(contentType.value, bodyText.value))

  const isImage = computed<boolean>(() => contentType.value.startsWith('image/') && bytes.value.length > 0)

  const isHtml = computed<boolean>(() => contentType.value.includes('html') && bodyText.value.length > 0)

  const pretty = computed<string | null>(() => {
    const text = bodyText.value

    if (!text) {
      return null
    }

    if (language.value === 'json') return prettyJson(text)
    if (language.value === 'markup') return prettyMarkup(text)
    if (language.value === 'form') return prettyForm(text)

    return null
  })

  const modes = computed<MessageMode[]>(() => {
    if (source.editable) {
      return ['raw']
    }

    const list: MessageMode[] = []

    if (pretty.value !== null) list.push('pretty')

    list.push('raw')

    if (/\r?\n[^\r\n]+:/.test(source.head)) list.push('headers')
    if (!/^HTTP\//.test(source.head) && paramRows(source.head, bodyText.value, contentType.value, true).length) list.push('params')
    if (boundaryOf(contentType.value) && bodyText.value) list.push('multipart')
    if (bytes.value.length) list.push('hex')
    if (isImage.value || isHtml.value) list.push('preview')

    return list
  })

  const mode = computed<MessageMode>({
    get: () => (modes.value.includes(preferred.value) ? preferred.value : (modes.value[0] ?? 'raw')),
    set: (value) => (preferred.value = value),
  })

  const rawText = computed<string>(() => {
    if (source.editable) {
      return model.value
    }

    const body = isBinary.value
      ? `[binary body · ${bytes.value.length} bytes · ${contentType.value || 'unknown type'} — see Hex or Preview]`
      : bodyText.value

    if (!source.head) {
      return body
    }

    return body ? `${source.head}\n\n${body}` : source.head
  })

  const baseTokens = computed<Token[]>(() => {
    if (mode.value === 'pretty' && pretty.value !== null) {
      const body = tokenizeBody(pretty.value, language.value)

      return source.head ? [...tokenizeMessage(source.head, contentType.value || null), { text: '\n\n', cls: '' }, ...body] : body
    }

    return source.head || source.editable ? tokenizeMessage(rawText.value, contentType.value || null) : tokenizeBody(rawText.value, language.value)
  })

  const tokens = computed<Token[]>(() => applyMarks(baseTokens.value, source.marks))

  /**
   * Secrets of the text on screen. The Pretty text of a form ends with its
   * decoded fields, which only their names tell apart.
   */
  function find(text: string): SecretSpan[] {
    const spans = findSecrets(text)

    if (mode.value !== 'pretty' || language.value !== 'form' || pretty.value === null) {
      return spans
    }

    const start = text.length - pretty.value.length
    const fields = findFormSecrets(bodyText.value).map((span) => ({ ...span, start: span.start + start, end: span.end + start }))

    return mergeSpans([...spans, ...fields])
  }

  const masked = computed(() => maskPieces(tokens.value, find))

  const shown = computed(() => (reveal.value ? tokens.value : masked.value.pieces))

  const secrets = computed<number>(() => masked.value.count)

  const locked = computed<boolean>(() => source.editable && secrets.value > 0 && !reveal.value)

  const previewHtml = computed<string>(() => (reveal.value ? bodyText.value : maskText(bodyText.value)))

  const hex = computed<string>(() => (mode.value === 'hex' ? hexDump(bytes.value) : ''))

  const imageSource = computed<string>(() => {
    if (!isImage.value || !source.body) {
      return ''
    }

    if (source.body.encoding === 'base64') {
      return `data:${contentType.value};base64,${source.body.content}`
    }

    return `data:${contentType.value};charset=utf-8,${encodeURIComponent(source.body.content)}`
  })

  const isEmpty = computed<boolean>(() => !source.editable && !source.head && !source.body)

  /**
   * Copy what the current mode shows, masked unless secrets are revealed.
   */
  async function copy(): Promise<void> {
    const prettyText = pretty.value !== null && source.head ? `${source.head}\n\n${pretty.value}` : pretty.value
    const full = mode.value === 'hex' ? hex.value : mode.value === 'pretty' && prettyText !== null ? prettyText : rawText.value
    const text = reveal.value || mode.value === 'hex' ? full : maskText(full, find)

    try {
      await navigator.clipboard.writeText(text)
      ui.notify('Copied')
    } catch (error) {
      ui.fail(error)
    }
  }

  return {
    contentType,
    modes,
    mode,
    tokens,
    shown,
    secrets,
    reveal,
    locked,
    previewHtml,
    hex,
    isImage,
    imageSource,
    isEmpty,
    bodyText,
    bytes,
    language,
    copy,
  }
}
