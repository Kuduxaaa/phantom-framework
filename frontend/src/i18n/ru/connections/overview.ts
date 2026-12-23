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
    mcpOn:            'MCP-сервер включён',
    mcpOff:           'Включите MCP-сервер',
    mcpOnText:        'Агенты с токеном могут подключаться к Phantom. Выключите сервер, чтобы разом отключить всех агентов.',
    mcpOffText:       'Пока он выключен, все внешние агенты получают отказ, а их открытые потоки закрываются.',
    turnOff:          'Выключить',
    turnOn:           'Включить',
    providersReady:   '{count} провайдер моделей готов | {count} провайдера моделей готовы | {count} провайдеров моделей готовы',
    providersText:    'Общайтесь с ними на странице агента. Добавьте OpenAI, Anthropic, DeepSeek, Gemini, Ollama или любой совместимый эндпоинт.',
    addAnother:       'Добавить ещё',
    enableProvider:   'Включите провайдера моделей',
    enableText:       '{count} провайдер настроен, но выключен. Включите его, чтобы общаться на странице агента. | {count} провайдера настроены, но выключены. Включите один, чтобы общаться на странице агента. | {count} провайдеров настроены, но выключены. Включите один, чтобы общаться на странице агента.',
    showConnections:  'Показать подключения',
    addModelTitle:    'Добавьте модель для общения',
    addModelText:     'Стандартный ИИ: Phantom обращается к OpenAI, Anthropic, DeepSeek, Gemini, Ollama, LM Studio или любому совместимому эндпоинту.',
    addModel:         'Добавить модель',
    agentsOnline:     '{count} внешний агент подключён | {count} внешних агента подключены | {count} внешних агентов подключены',
    agentsText:       'Claude Code, Codex или любой MCP-клиент работает с Phantom через свой токен и разрешения.',
    connectTitle:     'Подключите внешнего агента',
    waitingOne:       'Сейчас ни один агент не подключён. Запустите клиент с вашим токеном или подключите новый.',
    waitingMany:      'Сейчас ни один агент не подключён. Запустите клиент с одним из ваших токенов ({count}) или подключите новый.',
    bridgeText:       'Bridge: Claude Code, Codex или любой MCP-клиент подключается по токену и работает с Phantom.',
    connect:          'Подключить',
    approvals:        '{count} вызов ждёт вашего подтверждения | {count} вызова ждут вашего подтверждения | {count} вызовов ждут вашего подтверждения',
    approvalsText:    'Агент запросил действие сверх чтения. Разрешите или отклоните его в диалоге.',
    review:           'Посмотреть',
    testFailed:       '{name}: последняя проверка не прошла',
    testFailedText:   'Проверьте ключ и адрес, затем запустите проверку снова.',
    testAgain:        'Проверить снова',
    notConnected:     '{name} ещё не подключался',
    notConnectedText: 'Выполните команды, показанные при создании. Потеряли их? Перевыпустите токен в его строке, чтобы получить новые.',
  },
}

export default overview
