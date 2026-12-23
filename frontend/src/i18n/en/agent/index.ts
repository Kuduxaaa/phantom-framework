/**
 * English: the Agent page and panel chrome, merged from its parts. The
 * conversation content itself is never translated.
 */

import composer from './composer'
import page from './page'
import tasks from './tasks'
import thread from './thread'
import tools from './tools'

const agent = {
  ...page,
  ...composer,
  ...tasks,
  ...thread,
  ...tools,
}

export type AgentMessages = typeof agent

export default agent
