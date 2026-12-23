/**
 * Note folders as a tree, from the flat list the backend returns.
 */

import type { NoteFolder } from '@/api/notesTypes'

export interface FolderNode {
  folder:   NoteFolder
  depth:    number
  children: FolderNode[]
}

/**
 * Folders nested under their parents, siblings by name. A folder whose
 * parent is missing is shown at the top level.
 */
export function folderTree(folders: NoteFolder[]): FolderNode[] {
  const ids = new Set(folders.map((folder) => folder.id))
  const byParent = new Map<number | null, NoteFolder[]>()

  for (const folder of folders) {
    const parent = folder.parent_id !== null && ids.has(folder.parent_id) ? folder.parent_id : null

    byParent.set(parent, [...(byParent.get(parent) ?? []), folder])
  }

  function build(parent: number | null, depth: number): FolderNode[] {
    return (byParent.get(parent) ?? [])
      .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }))
      .map((folder) => ({ folder, depth, children: build(folder.id, depth + 1) }))
  }

  return build(null, 0)
}

/**
 * The tree without the branches that hold no note, keeping the folders
 * named in `kept` and the way to them.
 */
export function withNotes(tree: FolderNode[], kept: Set<number> = new Set()): FolderNode[] {
  return tree
    .map((node) => ({ ...node, children: withNotes(node.children, kept) }))
    .filter((node) => node.folder.note_count > 0 || node.children.length > 0 || kept.has(node.folder.id))
}

/**
 * The tree flattened in display order, leaving out the children of
 * collapsed folders.
 */
export function visibleFolders(tree: FolderNode[], collapsed: Set<number>): FolderNode[] {
  const rows: FolderNode[] = []

  function walk(nodes: FolderNode[]): void {
    for (const node of nodes) {
      rows.push(node)

      if (!collapsed.has(node.folder.id)) {
        walk(node.children)
      }
    }
  }

  walk(tree)

  return rows
}

/**
 * Ids of a folder and everything below it, so a folder is never moved
 * into its own subtree.
 */
export function subtreeIds(folders: NoteFolder[], rootId: number): Set<number> {
  const result = new Set<number>([rootId])

  let grown = true

  while (grown) {
    grown = false

    for (const folder of folders) {
      if (folder.parent_id !== null && result.has(folder.parent_id) && !result.has(folder.id)) {
        result.add(folder.id)
        grown = true
      }
    }
  }

  return result
}

/**
 * "parent / child" path of a folder, for labels.
 */
export function folderPath(folders: NoteFolder[], id: number | null): string {
  const names: string[] = []
  const seen = new Set<number>()

  let current = folders.find((folder) => folder.id === id)

  while (current && !seen.has(current.id)) {
    seen.add(current.id)
    names.unshift(current.name)
    current = folders.find((folder) => folder.id === current!.parent_id)
  }

  return names.join(' / ')
}
