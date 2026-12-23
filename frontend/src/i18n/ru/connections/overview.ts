/**
 * Russian: connection rows, their menu and the overview steps.
 */

import type { ConnectionsMessages } from '../../en/connections'

const overview: ConnectionsMessages['overview'] = {
  kinds: {
    standard: 'Стандартный ИИ',
    bridge:   'Bridge',
  },

  rows: {
    noModel:       'Нет модели по умолчанию',
    noClient:      'Клиента пока нет',
    custom:        'Свой набор',
    withoutAsking: 'без подтверждения: {count}',
    limitedVaults: 'не все пространства',
  },

  status: {
    disabled:     'Выключен',
    revoked:      'Отозван',
    expired:      'Истёк',
    connected:    'Подключён',
    degraded:     'Работает с перебоями',
    disconnected: 'Отключён',
    waiting:      'Ждёт первого подключения',
  },

  menu: {
    test:            'Проверить подключение',
    editPermissions: 'Изменить разрешения',
    rotate:          'Перевыпустить токен и показать настройку',
    disconnect:      'Отключить сейчас',
    revoke:          'Отозвать…',
  },

  steps: {
    approvals:        '{count} вызов ждёт вашего подтверждения | {count} вызова ждут вашего подтверждения | {count} вызовов ждут вашего подтверждения',
    approvalsText:    'Агент запросил действие сверх чтения. Разрешите или отклоните его в диалоге.',
    review:           'Посмотреть',
    testFailed:       '{name}: последняя проверка не прошла',
    testFailedText:   'Проверьте ключ и адрес, затем запустите проверку снова.',
    testAgain:        'Проверить снова',
  },
}

export default overview
