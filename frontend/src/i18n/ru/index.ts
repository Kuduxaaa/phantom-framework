/**
 * The Russian catalogue. Typed with the English one, so every key must
 * be present and no extra key may appear.
 */

import type { Messages } from '../en'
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

const ru: Messages = {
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

export default ru
