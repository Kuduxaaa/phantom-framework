import type { MessageBody } from '@/api/types'

/** Whether the body can be downloaded under the redaction policy. */
export function canMaskBody(body: Pick<MessageBody, 'content_encoding' | 'decoded'> | null): boolean {
  if (!body) {
    return false
  }
  if (body.decoded) {
    return true
  }

  return (body.content_encoding ?? '').toLowerCase().split(',').every((coding) => {
    const value = coding.trim()
    return value === '' || value === 'identity'
  })
}

/**
 * Build a body download link that states the user's choice: masked
 * (`reveal=false`) or as captured (`reveal=true`). The backend applies
 * the export policy to it.
 */
export function downloadHref(url: string, reveal: boolean): string {
  const [path = '', query = ''] = url.split('?', 2)
  const params = new URLSearchParams(query)

  params.set('reveal', String(reveal))

  return `${path}?${params.toString()}`
}
