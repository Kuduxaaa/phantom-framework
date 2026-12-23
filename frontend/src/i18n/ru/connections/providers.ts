/**
 * Russian: model providers (Standard AI): presets, forms, tests, usage.
 */

import type { ConnectionsMessages } from '../../en/connections'

const providers: ConnectionsMessages['providers'] = {
  loadFailed: 'Не удалось загрузить провайдеров',

  modes: {
    remote: 'удалённый',
    local:  'локальный',
  },

  presets: {
    cloud:        'Облако',
    local:        'На этой машине или в сети',
    yourEndpoint: 'ваш эндпоинт',

    hints: {
      openai:            'API-ключ с platform.openai.com',
      anthropic:         'API-ключ с console.anthropic.com',
      deepseek:          'API-ключ с platform.deepseek.com',
      gemini:            'API-ключ из Google AI Studio',
      openai_compatible: 'Любой эндпоинт с /chat/completions',
      ollama:            'Ollama на этой машине (её OpenAI-эндпоинт)',
      lmstudio:          'Локальный сервер LM Studio',
    },
  },

  form: {
    connection:      'Подключение',
    connectionHint:  '{hint}. К удалённым провайдерам Phantom обращается только по https и только на публичные адреса.',
    name:            'Название',
    namePlaceholder: 'Отображаемое имя',
    whereItRuns:     'Где работает',
    remote:          'Удалённо',
    local:           'Локально',
    baseUrl:         'Базовый URL',
    baseUrlLocal:    'Для локального провайдера допускается http.',
    baseUrlRemote:   'Только https.',
    confirmText:     'Для этого провайдера Phantom будет подключаться строго к {target} — и ни к чему больше на этой машине или в вашей сети.',
    confirmRefused:  'Редиректы, другие порты и адреса облачных метаданных по-прежнему запрещены, как и собственные порты API и прокси Phantom.',
    authorised:      'Разрешено: {target}. При смене хоста или порта подтверждение запросится снова.',
    confirmed:       'Подтверждено',
    allow:           'Разрешить {target}',
    credential:      'Учётные данные',
    credentialHint:  'Шифруются ключом конфигурации Phantom и хранятся в бэкенде. Больше никогда не передаются в интерфейс и недоступны через MCP.',
    secretSet:       'Задан. Вставьте новый, чтобы заменить.',
    secretSetEnds:   'Задан, оканчивается на {last4}. Вставьте новый, чтобы заменить.',
    apiKey:          'API-ключ',
    apiKeyOptional:  'API-ключ (необязательно)',
    keepKey:         'Оставьте пустым, чтобы сохранить текущий',
    pasteKey:        'Вставьте ключ',
  },

  grants: {
    title: 'Разрешения',
    hint:  'Функции, которые может вызывать модель, — это собственные возможности Phantom в пределах этих разрешений. В диалоге она работает в пространство этого диалога и может создавать новые пространства, если это разрешено. По умолчанию — «Только чтение».',
  },

  limits: {
    model:            'Модель',
    modelHint:        'Модель по умолчанию для новых диалогов; в каждом диалоге можно выбрать другую.',
    defaultModel:     'Модель по умолчанию',
    pickFromList:     'Выбрать из списка',
    typeInstead:      'Ввести вручную',
    refresh:          'Обновить',
    modelPlaceholder: 'например, gpt-4o-mini, llama3.1:8b',
    notListed:        '{model} (нет в списке)',
    waitingLocal:     'Разрешите хост и порт выше — и здесь появится список моделей.',
    waitingRemote:    'Укажите базовый URL и ключ выше — и здесь появится список моделей.',
    listing:          'Запрашиваем у провайдера список моделей…',
    contextLimit:     'Лимит контекста',
    contextHint:      'В токенах; пусто — как у модели.',
    maxOutput:        'Макс. ответ',
    maxOutputHint:    'Токенов на ответ.',
    timeout:          'Таймаут',
    timeoutHint:      'В секундах.',
    pricing:          'Цены и бюджеты',
    pricingHint:      'Цены нужны только для оценки стоимости; в расходе всегда показаны токены, о которых сообщил провайдер. Бюджет останавливает диалог до вызова, который мог бы его превысить.',
    priceIn:          'Ввод, $ за миллион токенов',
    priceOut:         'Вывод, $ за миллион токенов',
    notPriced:        'Без цены',
    perConversation:  'Токенов на диалог',
    perDay:           'Токенов в день',
    noBudget:         'Без бюджета',
  },

  problems: {
    name:    'Укажите название провайдера',
    baseUrl: 'Введите полный базовый URL http(s)',
    https:   'Удалённые провайдеры работают по https',
    confirm: 'Подтвердите {host}:{port}',
    key:     'Вставьте API-ключ',
  },

  test: {
    notTested:        'Ещё не проверялся',
    connected:        'Подключено',
    failed:           'Проверка не прошла',
    auth:             'Провайдер отклонил учётные данные',
    rate_limit:       'Провайдер ограничил частоту запросов',
    unavailable:      'Не удалось связаться с провайдером',
    invalid_model:    'Неизвестная модель',
    context_exceeded: 'Превышен контекст',
    interrupted:      'Соединение прервано',
    bad_request:      'Провайдер отклонил запрос',
    egress_refused:   'Заблокировано защитой исходящих подключений',
  },

  format: {
    thousands: '{n} тыс.',
    millions:  '{n} млн',
    estimate:  '≈ ${n}',
  },

  usage: {
    title:      'Расход',
    intro:      'Токены — это то, что сообщили провайдеры. Стоимость — оценка по вашим ценам, показана отдельно.',
    period:     'Период',
    today:      'Сегодня',
    days:       '{count} день | {count} дня | {count} дней',
    byProvider: 'Провайдер',
    byDay:      'День',
    byConvo:    'Диалог',
    actual:     'Фактические токены',
    line:       'ввод {input} · вывод {output} · {count} вызов | ввод {input} · вывод {output} · {count} вызова | ввод {input} · вывод {output} · {count} вызовов',
    estimated:  'Оценка стоимости',
    unpriced:   '{count} вызов без цены не учтён | {count} вызова без цены не учтены | {count} вызовов без цены не учтены',
    allPriced:  'Все вызовы с ценой',
    groupBy:    'Группировать по',
    calls:      'Вызовы',
    in:         'Ввод',
    out:        'Вывод',
    estimate:   'Оценка',
    empty:      'За этот период вызовов провайдеров не было.',
  },
}

export default providers
