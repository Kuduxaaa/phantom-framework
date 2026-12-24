/**
 * The skill library as the Skills page shows it: the user's own skills,
 * then the built-in ones. Holds the list, the categories, the open skill
 * with its `SKILL.md` text, and whether a new skill is being written.
 */

import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { skillsApi } from '@/api/resources'
import type { Skill, SkillCategory, SkillSummary } from '@/api/skillTypes'

export const useSkillsStore = defineStore('skills', () => {
  const items = ref<SkillSummary[]>([])
  const categories = ref<SkillCategory[]>([])
  const activeId = ref<string>('')
  const detail = ref<Skill | null>(null)
  const markdown = ref<string | null>(null)
  const creating = ref<boolean>(false)
  const loading = ref<boolean>(false)
  const loaded = ref<boolean>(false)

  const active = computed<SkillSummary | undefined>(() => items.value.find((item) => item.id === activeId.value))
  const labels = computed<Map<string, string>>(() => new Map(categories.value.map((category) => [category.id, category.label])))

  let selection = 0

  async function load(): Promise<void> {
    loading.value = true

    try {
      const [page, found] = await Promise.all([skillsApi.list(), skillsApi.categories()])

      items.value = page.items
      categories.value = found
      loaded.value = true

      if (!creating.value && !items.value.some((item) => item.id === activeId.value)) {
        activeId.value = ''
        detail.value = null
        markdown.value = null

        if (items.value[0]) {
          await select(items.value[0].id)
        }
      }
    } finally {
      loading.value = false
    }
  }

  /**
   * Open a skill: its full read and the `SKILL.md` of its current version.
   * Only the answer for the latest selection is kept.
   */
  async function select(id: string): Promise<void> {
    const ticket = ++selection
    const summary = items.value.find((item) => item.id === id)

    creating.value = false
    activeId.value = id

    if (!summary) {
      return
    }

    const [skill, version] = await Promise.all([
      skillsApi.get(id, summary.scope),
      skillsApi.version(id, summary.number, summary.scope),
    ])

    if (ticket === selection) {
      detail.value = skill
      markdown.value = version.markdown
    }
  }

  /**
   * Turn a skill on or off.
   */
  async function setEnabled(skill: SkillSummary, enabled: boolean): Promise<void> {
    const changed = await (enabled ? skillsApi.enable(skill.id, skill.scope) : skillsApi.disable(skill.id, skill.scope))

    items.value = items.value.map((item) => (item.id === skill.id ? { ...item, enabled: changed.enabled } : item))

    if (detail.value?.id === skill.id) {
      detail.value = { ...detail.value, enabled: changed.enabled }
    }
  }

  /**
   * Copy a built-in skill into the user's library, to change it, under the same id, which then shadows the original.
   */
  async function copy(skill: SkillSummary): Promise<Skill> {
    const copied = await skillsApi.copy(skill.id, skill.scope)

    await load()
    await select(copied.id)

    return copied
  }

  async function save(skill: SkillSummary, text: string): Promise<Skill> {
    const saved = await skillsApi.save(skill.id, text)

    await load()
    await select(saved.id)

    return saved
  }

  async function create(text: string): Promise<Skill> {
    const created = await skillsApi.create(text)

    creating.value = false
    await load()
    await select(created.id)

    return created
  }

  async function importSkill(text: string, replace = false): Promise<Skill> {
    const imported = await skillsApi.import(text, replace)

    creating.value = false
    await load()
    await select(imported.id)

    return imported
  }

  /**
   * Delete a skill of its own library. A skill it shadowed becomes visible again.
   */
  async function remove(skill: SkillSummary): Promise<void> {
    await skillsApi.remove(skill.id)

    if (activeId.value === skill.id) {
      activeId.value = ''
    }

    await load()
  }

  async function restore(skill: SkillSummary, number: number): Promise<Skill> {
    const restored = await skillsApi.restore(skill.id, number)

    await load()
    await select(restored.id)

    return restored
  }

  function startNew(): void {
    selection++
    creating.value = true
    activeId.value = ''
    detail.value = null
    markdown.value = null
  }

  function cancelNew(): void {
    creating.value = false

    if (items.value[0]) {
      void select(items.value[0].id)
    }
  }

  function label(category: string): string {
    return labels.value.get(category) ?? category
  }

  return {
    items,
    categories,
    activeId,
    active,
    detail,
    markdown,
    creating,
    loading,
    loaded,
    load,
    select,
    setEnabled,
    copy,
    save,
    create,
    importSkill,
    remove,
    restore,
    startNew,
    cancelNew,
    label,
  }
})
