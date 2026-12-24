/**
 * Bug bounty accounts and their programs (`docs/guides/programs.md`),
 * read a page at a time. Tokens go to the backend and never come back.
 */

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import type { AccountInput, BountyAccount, BountyProgram, DirectoryQuery, SyncResult } from '@/api/bountyTypes'
import { bountyApi } from '@/api/resources'
import { useVaultsStore } from './vaults'

const PAGE = 50

export const useBountyStore = defineStore('bounty', () => {
  const vaults = useVaultsStore()

  const accounts = ref<BountyAccount[]>([])
  const programs = ref<BountyProgram[]>([])
  const total = ref<number>(0)
  const ready = ref<boolean>(false)
  const syncing = ref<boolean>(false)

  let turn = 0
  let query: DirectoryQuery = {}

  const inUse = computed<BountyProgram | null>(() => programs.value.find((item) => item.vault_id !== null && item.vault_id === vaults.activeId) ?? null)

  async function loadAccounts(): Promise<void> {
    accounts.value = await bountyApi.accounts()
  }

  /**
   * The first page of a search; an answer that a newer search overtook
   * is dropped.
   */
  async function search(wanted: DirectoryQuery = query): Promise<void> {
    const mine = (turn += 1)

    query = wanted

    const page = await bountyApi.directory({ ...wanted, limit: PAGE, offset: 0 })

    if (mine === turn) {
      programs.value = page.items
      total.value = page.total
    }
  }

  async function more(): Promise<void> {
    const mine = turn
    const page = await bountyApi.directory({ ...query, limit: PAGE, offset: programs.value.length })

    if (mine === turn) {
      const known = new Set(programs.value.map((item) => item.id))

      programs.value = [...programs.value, ...page.items.filter((item) => !known.has(item.id))]
      total.value = page.total
    }
  }

  async function load(): Promise<void> {
    await loadAccounts()

    if (accounts.value.length) {
      await search()
    }

    ready.value = true
  }

  async function sync(id: number): Promise<SyncResult> {
    syncing.value = true

    try {
      const result = await bountyApi.sync(id)

      await Promise.all([loadAccounts(), search()])

      return result
    } finally {
      syncing.value = false
    }
  }

  async function connect(input: AccountInput): Promise<BountyAccount> {
    const account = await bountyApi.connect(input)

    accounts.value = [...accounts.value, account]

    return account
  }

  async function disconnect(id: number): Promise<void> {
    await bountyApi.disconnect(id)
    accounts.value = accounts.value.filter((item) => item.id !== id)
    await search()
  }

  return { accounts, programs, total, ready, syncing, inUse, load, search, more, sync, connect, disconnect }
})
