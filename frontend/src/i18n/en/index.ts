/**
 * The English catalogue, the source of truth for every language.
 *
 * One module per area of the interface; each exports its messages and
 * their type. Other languages are typed with `Messages`, so a key that
 * English has and a translation lacks (or the other way round) fails
 * the type check.
 */

import agent from './agent'
import ai from './ai'
import common from './common'
import connections from './connections'
import coverage from './coverage'
import findings from './findings'
import integrations from './integrations'
import menus from './menus'
import palette from './palette'
import scans from './scans'
import settings from './settings'
import shell from './shell'
import skills from './skills'
import files from './files'
import time from './time'
import workspace from './workspace'
import welcome from './welcome'
import plans from './plans'
import workflows from './workflows'

const en = {
  agent,
  ai,
  common,
  connections,
  coverage,
  findings,
  integrations,
  menus,
  palette,
  scans,
  settings,
  shell,
  skills,
  files,
  time,
  workspace,
  welcome,
  plans,
  workflows,
}

export type Messages = typeof en

export default en
