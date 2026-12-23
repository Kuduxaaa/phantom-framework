import { describe, expect, it } from 'vitest'
import type { PayloadCollection } from '@/api/payloadTypes'
import type { Tag } from '@/api/annotationTypes'
import type { SignatureTemplate, Vault } from '@/types'
import { collectionMenu, exportOf, payloadItemMenu, PAYLOAD_EXPORTS } from '../menus/payloads'
import { signatureCopy, signatureMenu } from '../menus/signature'
import { tagMenu, tagObjectMenu } from '../menus/tags'
import { menuIds } from '../menus/types'

function signature(over: Partial<SignatureTemplate> = {}): SignatureTemplate {
  return { id: 'sqli', pk: 3, signature_id: 'sqli', name: 'SQLi', source: 'builtin', is_active: true, ...over } as SignatureTemplate
}

function collection(over: Partial<PayloadCollection> = {}): PayloadCollection {
  return { id: 7, name: 'XSS', scope: 'vault', archived: false, item_count: 12, ...over } as PayloadCollection
}

describe('signature menu', () => {
  it('offers delete only for custom signatures', () => {
    expect(menuIds(signatureMenu(signature()))).toEqual(['open', 'duplicate', 'disable', 'copy'])
    expect(menuIds(signatureMenu(signature({ source: 'user', is_active: false })))).toEqual(['open', 'duplicate', 'enable', 'copy', 'delete'])
  })

  it('rewrites only the top-level id and name of a copy', () => {
    const copy = signatureCopy('id: sqli\nname: SQLi\nrequests:\n  - id: inner\n', 'sqli', 'SQLi')

    expect(copy).toBe('id: sqli-copy\nname: "SQLi (copy)"\nrequests:\n  - id: inner\n')
  })
})

describe('payload menus', () => {
  it('adds open and rename on the sidebar row only', () => {
    expect(menuIds(collectionMenu(collection(), true)).slice(0, 2)).toEqual(['open', 'rename'])
    expect(menuIds(collectionMenu(collection(), false))).not.toContain('rename')
  })

  it('duplicates across libraries and restores archived collections', () => {
    expect(menuIds(collectionMenu(collection({ scope: 'global', archived: true }), true))).toEqual(expect.arrayContaining(['dup:same', 'dup:vault', 'restore']))
    expect(menuIds(collectionMenu(collection(), true))).toContain('dup:global')
  })

  it('lists every export and disables it for an empty collection', () => {
    const exports = collectionMenu(collection({ item_count: 0 }), true).find((item) => item.id === 'export')

    expect(exports?.disabled).toBe(true)
    expect(exports?.children).toHaveLength(PAYLOAD_EXPORTS.length)
    expect(exportOf('export:json')?.format).toBe('json')
    expect(exportOf('link')).toBeUndefined()
  })

  it('keeps an archived collection read-only', () => {
    expect(menuIds(payloadItemMenu(1, true))).toEqual(['copy', 'all'])
    expect(menuIds(payloadItemMenu(3, false))).toEqual(['edit', 'copy', 'all', 'trim', 'drop_empty', 'dedupe', 'delete'])
    expect(payloadItemMenu(3, false).at(-1)?.label).toBe('Delete 3 payloads')
  })
})

describe('tag menus', () => {
  it('checks the current colour', () => {
    const colours = tagMenu({ id: 1, name: 'idor', color: 'red', count: 2 } as Tag).find((item) => item.id === 'color')

    expect(colours?.children?.filter((item) => item.checked).map((item) => item.id)).toEqual(['color:red'])
  })

  it('has nothing for an object that is gone', () => {
    expect(tagObjectMenu(false)).toEqual([])
    expect(menuIds(tagObjectMenu(true))).toEqual(['open', 'link', 'attach'])
  })
})
