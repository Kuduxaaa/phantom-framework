import { readFileSync } from 'node:fs'
import { basename } from 'node:path'

import { countTask, emptyCounts, parseMilestone, parseShipped } from './parse'

import type { RoadmapData } from './types'

const milestoneFile = /^m\d+-(?!status\.md$).+\.md$/

/**
 * The repository the roadmap links commits to.
 */
export const repository = 'https://github.com/Kuduxaaa/phantom-framework'

/**
 * Build the roadmap data from files in docs/roadmap: every milestone file
 * (m0…m10) and, when given, verification-log.md for recently shipped work.
 *
 * @param files Absolute paths; files that are neither are ignored.
 */
export function buildRoadmap(files: string[]): RoadmapData {
  const milestones = files
    .filter((file) => milestoneFile.test(basename(file)))
    .map((file) => parseMilestone(readFileSync(file, 'utf-8'), `roadmap/${basename(file)}`))
    .sort((a, b) => Number(a.id.slice(1)) - Number(b.id.slice(1)))

  const counts = emptyCounts()

  milestones.forEach((milestone) => {
    milestone.sections.forEach((section) => {
      section.tasks.forEach((task) => countTask(counts, task.status))
    })
  })

  const log = files.find((file) => basename(file) === 'verification-log.md')

  return {
    milestones,
    counts,
    shipped: log ? parseShipped(readFileSync(log, 'utf-8'), 6) : [],
    repository,
  }
}
