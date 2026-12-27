/**
 * Russian: words shared by every area.
 */

import type { CommonMessages } from '../en/common'

const common: CommonMessages = {
  actions: {
    add:       'Добавить',
    apply:     'Применить',
    archive:   'Архивировать',
    back:      'Назад',
    cancel:    'Отмена',
    clear:     'Очистить',
    close:     'Закрыть',
    confirm:   'Подтвердить',
    continue:  'Продолжить',
    copy:      'Копировать',
    create:    'Создать',
    delete:    'Удалить',
    deleteEll: 'Удалить…',
    disable:   'Выключить',
    discard:   'Отменить изменения',
    dismiss:   'Скрыть',
    done:      'Готово',
    edit:      'Изменить',
    enable:    'Включить',
    export:    'Экспорт',
    hide:      'Скрыть',
    import:    'Импорт',
    keep:      'Оставить',
    more:      'Ещё',
    next:      'Далее',
    open:      'Открыть',
    pin:       'Закрепить',
    remove:    'Убрать',
    rename:    'Переименовать',
    reset:     'Сбросить',
    restore:   'Восстановить',
    retry:     'Повторить',
    revoke:    'Отозвать',
    save:      'Сохранить',
    search:    'Поиск',
    select:    'Выбрать',
    send:      'Отправить',
    show:      'Показать',
    start:     'Запустить',
    stop:      'Остановить',
    unpin:     'Открепить',
  },

  states: {
    loading:  'Загрузка…',
    saving:   'Сохранение…',
    saved:    'Сохранено',
    deleting: 'Удаление…',
    copied:   'Скопировано',
    on:       'Вкл.',
    off:      'Выкл.',
    none:     'Нет',
    never:    'Никогда',
    unknown:  'Неизвестно',
    planned:  'в планах',
  },

  messages: {
    somethingWrong: 'Что-то пошло не так',
    copyFailed:     'Не удалось скопировать в буфер обмена',
    noMatches:      'Ничего не найдено',
    noHost:         'Без отдельного хоста',
  },

  counts: {
    selected: 'Выбрано: {count}',
    results:  '{count} результат | {count} результата | {count} результатов',
    items:    '{count} элемент | {count} элемента | {count} элементов',
    more:     'Показать ещё {count} | Показать ещё {count} | Показать ещё {count}',
  },

  annotations: {
    bookmark:       'Закладка',
    removeBookmark: 'Убрать закладку',
    addTag:         'Метка',
    addTagAria:     'Добавить метку',
    addNote:        'Заметка',
    tagged:         '{count} отмечено здесь · всё с этой меткой',
  },
}

export default common
