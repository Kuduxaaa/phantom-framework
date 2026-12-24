/**
 * Language of a Markdown export: English at the site root, Russian
 * under `/ru/`.
 */
export type LlmsLang = 'en' | 'ru'

/**
 * Fixed text of llms.txt, llms-full.txt and the Markdown renderings of
 * the home page and the roadmap overview, per language.
 */
export interface LlmsLabels {
  title       : string
  fullTitle   : string
  summary     : string
  everyPage   : (fullUrl: string) => string
  otherLang   : (indexUrl: string) => string
  start       : string
  overview    : string
  english     : string
  workstation : string
  principles  : string
  available   : string
  inProgress  : string
  status      : string
  readMore    : string
  roadmap     : string
  roadmapLede : (total: number, milestones: number, done: number, percent: number, progress: number, planned: number) => string
  roadmapNote : string
  milestones  : string
  tableHead   : string
  building    : string
  shipped     : string
}

const en: LlmsLabels = {
  title     : 'Phantom Framework',
  fullTitle : 'Phantom Framework documentation',
  summary   : [
    'Phantom is a local-first security research workstation. It brings an intercepting',
    'proxy, a manual HTTP workspace, a scanner and findings triage, research notes and',
    'reports into one workspace,',
    'with scope enforced by the backend for every interface. People and AI agents work in',
    'the same context: the web interface, the REST API and the built-in MCP server share',
    'one service layer. Everything runs on the researcher\'s machine and listens on 127.0.0.1.',
  ].join(' '),
  everyPage   : (fullUrl) => `Every page is available as Markdown at the URLs below; ${fullUrl} holds all of them in one file.`,
  otherLang   : (indexUrl) => `The documentation in Russian: ${indexUrl}`,
  start       : 'Start',
  overview    : 'Overview',
  english     : '',
  workstation : 'The workstation',
  principles  : 'Principles',
  available   : 'Available',
  inProgress  : 'In progress',
  status      : 'Status',
  readMore    : 'Read more',
  roadmap     : 'Roadmap',
  roadmapLede : (total, milestones, done, percent, progress, planned) =>
    `${total} tasks across ${milestones} milestones: ${done} done (${percent}%), ${progress} in progress, ${planned} planned.`,
  roadmapNote : 'Done is a checked task; in progress is an open task with delivered work recorded against it; planned has nothing delivered yet.',
  milestones  : 'Milestones',
  tableHead   : '| Milestone | Priority | Done | In progress | Planned | Total |',
  building    : 'Now building',
  shipped     : 'Recently shipped',
}

const ru: LlmsLabels = {
  title     : 'Phantom Framework',
  fullTitle : 'Документация Phantom Framework',
  summary   : [
    'Phantom — локальная рабочая станция для исследований безопасности. Перехватывающий',
    'прокси, ручная работа с HTTP, сканер и триаж находок, исследовательские заметки и',
    'отчёты собраны в одном рабочем пространстве вокруг хранилищ (по одному на программу',
    'или проект), а скоуп для каждого интерфейса проверяет бэкенд. Люди и ИИ-агенты',
    'работают в одном контексте: веб-интерфейс, REST API и встроенный MCP-сервер',
    'используют один слой сервисов. Всё работает на машине исследователя и слушает 127.0.0.1.',
  ].join(' '),
  everyPage   : (fullUrl) => `Каждая страница доступна в Markdown по ссылкам ниже; ${fullUrl} содержит их все в одном файле. Технические имена, команды и код оставлены как в оригинале.`,
  otherLang   : (indexUrl) => `The documentation in English: ${indexUrl}`,
  start       : 'Начало',
  overview    : 'Обзор',
  english     : ' (на английском)',
  workstation : 'Рабочая станция',
  principles  : 'Принципы',
  available   : 'Доступно',
  inProgress  : 'В работе',
  status      : 'Статус',
  readMore    : 'Подробнее',
  roadmap     : 'Дорожная карта',
  roadmapLede : (total, milestones, done, percent, progress, planned) =>
    `Задач: ${total} в ${milestones} этапах. Готово: ${done} (${percent}%), в работе: ${progress}, запланировано: ${planned}.`,
  roadmapNote : 'Готово — отмеченная задача; в работе — открытая задача, по которой уже есть сделанная работа; запланировано — по задаче ещё ничего не сделано. Тексты задач приведены на английском, как в файлах этапов.',
  milestones  : 'Этапы',
  tableHead   : '| Этап | Приоритет | Готово | В работе | Запланировано | Всего |',
  building    : 'Сейчас в работе',
  shipped     : 'Недавно выпущено',
}

/**
 * Labels for a language.
 *
 * @param lang Export language.
 */
export function llmsLabels(lang: LlmsLang): LlmsLabels {
  return lang === 'ru' ? ru : en
}
