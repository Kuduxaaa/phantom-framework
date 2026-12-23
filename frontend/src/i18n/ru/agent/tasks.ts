/**
 * Russian: the ready tasks behind "Ask agent" on a finding and a request.
 */

import type { AgentTasksMessages } from '../../en/agent/tasks'

const tasks: AgentTasksMessages = {
  tasks: {
    ask:       'Спросить агента',
    review:    'Вы увидите сообщение до отправки.',
    verify:    'Проверить, что проблема есть',
    triage:    'Оценить серьёзность',
    report:    'Написать отчёт',
    fix:       'Объяснить исправление',
    explain:   'Объяснить запрос',
    inspect:   'Найти проблемы',
    otherUser: 'Повторить от другого пользователя',
    own:       'Спросить другое…',
  },
}

export default tasks
