/**
 * Russian: the Agent page and panel chrome, merged from its parts.
 */

import type { AgentMessages } from '../../en/agent'
import composer from './composer'
import page from './page'
import tasks from './tasks'
import thread from './thread'
import tools from './tools'

const agent: AgentMessages = {
  ...page,
  ...composer,
  ...tasks,
  ...thread,
  ...tools,
}

export default agent
