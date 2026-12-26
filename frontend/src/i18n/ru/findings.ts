/**
 * Russian: reading a finding and the list beside it.
 */

import type { FindingsMessages } from '../en/findings'

const findings: FindingsMessages = {
  list: {
    label:   'Находки',
    search:  'Название, CWE или адрес',
    none:    'Ничего не найдено.',
    back:    'Все находки',
    places:  '{count} место | {count} места | {count} мест',
  },

  confidence: {
    tentative: 'Предположительная',
    firm:      'Уверенная',
    certain:   'Точная',
  },

  read: {
    recorded:        'записана {ago}',
    crossReference:  '{name}: {title} (перекрёстная ссылка, а не заявление о соответствии)',
    input:           'Параметр',
    triage:          'Разбор',
    status:          'Статус',
    confidence:      'Уверенность',
    confidenceSaved: 'Уверенность: {value}',
    duplicate:       'Дубликат находки',
    split:           'Отделить',
    splitDone:       'Отделена. Статус снова: {status}',
    retesting:       'Запрос отправляется снова…',
    openRequest:     'Открыть запрос',
    meaning:         'Что это значит',
    meaningEmpty:    'Описания нет.',
    meaningHint:     'В чём проблема, где она и что с ней может сделать атакующий?',
    meaningSaved:    'Описание сохранено',
    fix:             'Как исправить',
    fixEmpty:        'Исправление не записано.',
    fixHint:         'Как команде это исправить? Конкретные шаги, которые можно проверить.',
    fixSaved:        'Исправление сохранено',
    references:      'Ссылки',
    details:         'Подробности',
    detailsHint:     'Источник и CVSS',
    history:         'История',
    cvssSaved:       'CVSS сохранён',
  },

  proof: {
    title:        'Доказательство',
    shown:        '{shown} из {count}',
    more:         'Показать ещё {count} запрос | Показать ещё {count} запроса | Показать ещё {count} запросов',
    none:         'Доказательство для этой находки не сохранено.',
    sent:         'Отправлено',
    answered:     'Получено',
    request:      'Показать запрос',
    hideRequest:  'Скрыть запрос',
    curl:         'Копировать как cURL',
    curlCopied:   'Команда cURL скопирована',
    curlCopiedBut: 'Команда cURL скопирована ({notes})',
    binaryLeft:   'без двоичного тела',
    redacted:     'секреты скрыты',
    limits:       'Чего эта проверка не определяет',
    reproduction: 'Воспроизведение',
  },

  linked: {
    title:       'Связанные запросы',
    bundle:      'Пакет доказательств',
    bundleHint:  'Находка, эти запросы, подписи к ним и вложенные файлы в ZIP, учётные данные скрыты',
    changed:     'Сохранённый запрос больше не совпадает со связанным. Свяжите его снова, чтобы принять изменение.',
    kept:        'SHA-256 {hash} на момент связывания',
    keptBy:      'SHA-256 {hash} на момент связывания, Phantom {version}',
    agent:       'агент',
    you:         'вы',
    caption:     'Подпись',
    captionHint: 'Что показывает этот запрос',
    urlCopied:   'URL скопирован',
    unlinked:    'Запрос отвязан. В истории он остаётся',
    missing:     'Этого запроса больше нет в истории.',
    message:     'Сообщение',
    request:     'Запрос',
    response:    'Ответ',
    noResponse:  'Ответ не записан',
    open:        'Открыть в прокси',
  },

  origin: {
    source:   'Источник',
    recorded: 'Записана в Phantom {version}',
    scan:     'Сканирование',
    signature: 'Сигнатура',
    scope:    'Скоуп',
  },

  act: {
    ask:           'Удалить находку вместе с доказательствами?',
    retest:        'Проверить снова',
    rescan:        'Сканировать цель снова…',
    prove:         'Подтвердить в браузере',
    proving:       'Открывается в браузере…',
    proven:        '{message}. Снимок сохранён с находкой.',
    writeReport:   'Написать отчёт',
    writeReportEll: 'Написать отчёт…',
    markReported:  'Отметить отправленной',
    reported:      'Находка отмечена отправленной',
    remove:        'Удалить находку…',
    validate:      'Подтвердить',
    validateHint:  'Отмечает, что вы проверили находку сами. Чтобы отправить её запрос снова, выберите «Проверить снова».',
    validated:     'Находка подтверждена',
    severitySaved: 'Уровень опасности изменён',
    statusSaved:   'Статус изменён',
    removed:       'Находка удалена',
  },
}

export default findings
