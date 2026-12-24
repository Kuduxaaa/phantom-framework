/**
 * Russian: Access, Connections, connection rows and their actions.
 */

import type enAccess from '../../en/ai/access'

const access: typeof enAccess = {
  access: {
    list:          'Подключение',
    empty:         'Сначала добавьте подключение: его права настраиваются здесь и при добавлении.',
  },

  editor: {
    label:         'Права: {name}',
    everyProvider: 'Запросы на подтверждение появляются в диалоге.',
    everyToken:    'Изменения закрывают его открытые потоки.',
    permissions:   'Права',
    permissionsNote: 'По каждому ресурсу',
    saved:         'Сохранено: {name}',
  },

  autoApprove: {
    title:         'Разрешено без подтверждения',
    count:         '{on} из {total}',
    none:          'Всегда спрашивает',
    hint:          'Чтение никогда не требует подтверждения. Всё остальное, включая удаление, ждёт вашего «Разрешить» или «Отклонить» в диалоге, если не включено здесь.',
    selectAll:     'Выбрать все',
    deselectAll:   'Снять все',
    allow:         'Разрешать {key} без подтверждения',
    nothing:       'Сверх чтения ничего не выдано, поэтому без подтверждения ничего не выполняется.',
  },

  connections: {
    all:           'Все {count}',
    standard:      'Стандартный ИИ {count}',
    bridge:        'Bridge {count}',
    show:          'Показать',
    showRevoked:   'Показать отозванные',
    revokedCount:  'Показать отозванные ({count})',
    list:          'Подключения',
    emptyType:     'Подключений этого типа пока нет.',
  },

  row: {
    active:        'Активность {when}',
    noActivity:    'Активности пока нет',
    edit:          'Изменить {name}',
    tokenPrefix:   'Префикс токена',
    endpoint:      'Эндпоинт',
    actions:       'Действия для {name}',
    deleteAsk:     'Удалить? Ключ будет удалён, диалоги останутся.',
    revokeAsk:     'Отозвать? Его следующий запрос будет отклонён.',
  },

  actions: {
    testOk:        '{name}: подключено, {count} модель ({ms} мс) | {name}: подключено, {count} модели ({ms} мс) | {name}: подключено, {count} моделей ({ms} мс)',
    testFailed:    '{name}: {reason}',
    removed:       'Удалено: {name}. Диалоги остаются',
  },
}

export default access
