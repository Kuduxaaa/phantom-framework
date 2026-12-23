/**
 * Russian: describing a workflow in words on the Workflows page.
 */

import type { WorkflowsMessages } from '../en/workflows'

const workflows: WorkflowsMessages = {
  describe: {
    label:       'Опишите задачу',
    placeholder: 'Каждый день сообщай, какие находки ещё новые…',
    send:        'Попросить агента собрать',
    hint:        'Агент соберёт его. Он останется выключенным, пока вы его не включите.',
    noAgent:     'Сначала подключите агента: Настройки → Подключения.',
    readOnly:    '{name} может здесь только читать. Разрешите создание в пространстве: Настройки → Подключения.',
    made:        'Собрано и выключено. Посмотрите и включите',
  },
}

export default workflows
