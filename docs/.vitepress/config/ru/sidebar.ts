import type { DefaultTheme } from 'vitepress'

/**
 * Sidebar item for a page that exists only in English: the Russian name,
 * a quiet EN mark, and the English URL.
 *
 * @param text Russian label.
 * @param link English page link without the `/en` prefix.
 */
function english(text: string, link: string): DefaultTheme.SidebarItem {
  return { text: `${text}<span class="kuro-lang-mark">EN</span>`, link: `/en${link}` }
}

/**
 * Russian sidebar, the English sidebar one for one. Translated pages link
 * under `/ru/`; design notes and the roadmap trackers link to the English
 * pages and carry an EN mark.
 */
export const ruSidebar: DefaultTheme.SidebarItem[] = [
  {
    text  : 'Введение',
    items : [
      { text: 'Начало работы',      link: '/ru/getting-started' },
      { text: 'Зачем Phantom',      link: '/ru/why-phantom' },
      { text: 'Модель развёртывания', link: '/ru/guides/deployment-models' },
      { text: 'Основные понятия',   link: '/ru/concepts' },
      { text: 'Архитектура',        link: '/ru/architecture' },
      { text: 'Карта документации', link: '/ru/README' },
    ],
  },
  {
    text      : 'Перехват',
    collapsed : false,
    items     : [
      { text: 'Рабочее пространство и скоуп', link: '/ru/guides/workspace' },
      { text: 'Прокси',                link: '/ru/guides/proxy/' },
      { text: 'HTTP-история',          link: '/ru/guides/proxy/history' },
      { text: 'Протоколы и Intercept', link: '/ru/guides/proxy/protocols' },
      { text: 'Поиск и замена',        link: '/ru/guides/proxy/match-replace' },
      { text: 'Вышестоящий прокси',    link: '/ru/guides/proxy/upstream' },
      { text: 'Перехват и хранение',   link: '/ru/guides/proxy/capture' },
      { text: 'Импорт и экспорт HAR',  link: '/ru/guides/proxy/har' },
      { text: 'Сессии WebSocket',      link: '/ru/guides/proxy/websocket' },
    ],
  },
  {
    text      : 'Исследование',
    collapsed : false,
    items     : [
      { text: 'Разведка',                    link: '/ru/guides/recon' },
      { text: 'Repeater',                    link: '/ru/guides/repeater' },
      { text: 'Intruder',                    link: '/ru/guides/intruder' },
      { text: 'Проверка доступа',            link: '/ru/guides/access-check' },
      { text: 'Внеполосные вызовы',          link: '/ru/guides/oob' },
      { text: 'Коллекции полезных нагрузок', link: '/ru/guides/payloads' },
      { text: 'Comparer',                    link: '/ru/guides/comparer' },
      { text: 'Decoder',                     link: '/ru/guides/decoder' },
      { text: 'Sequencer',                   link: '/ru/guides/sequencer' },
      { text: 'Коллекции',                   link: '/ru/guides/collections' },
      { text: 'Тестовые учётные записи',     link: '/ru/guides/session-profiles' },
      { text: 'Исследовательский браузер',   link: '/ru/guides/research-browser' },
      { text: 'Сканирования',                link: '/ru/guides/scans' },
      { text: 'Исследование при сканировании', link: '/ru/guides/scan-research' },
      { text: 'Бенчмарк обнаружения',        link: '/ru/guides/benchmark' },
      { text: 'Песочница агента',            link: '/ru/guides/agent-sandbox' },
      { text: 'Среды выполнения',            link: '/ru/guides/execution-environments' },
      { text: 'Уведомления',               link: '/ru/guides/notifications' },
      { text: 'Вебхуки',                   link: '/ru/guides/webhooks' },
      { text: 'Трекеры задач',             link: '/ru/guides/trackers' },
      { text: 'Конвейеры (CI/CD)',         link: '/ru/guides/ci' },
      { text: 'Одобрение агентов',         link: '/ru/guides/agent-approvals' },
      { text: 'Рабочие процессы',          link: '/ru/guides/workflows' },
    ],
  },
  {
    text      : 'Документирование',
    collapsed : false,
    items     : [
      { text: 'Исследовательские заметки', link: '/ru/guides/notes' },
      { text: 'Аннотации и теги',          link: '/ru/guides/annotations' },
      { text: 'Находки',                   link: '/ru/guides/findings' },
      { text: 'Наблюдения',                link: '/ru/guides/observations' },
      { text: 'Asset Intelligence',        link: '/ru/guides/assets' },
      { text: 'Программы баг-баунти',      link: '/ru/guides/programs' },
      { text: 'Report Studio',             link: '/ru/guides/reports' },
      { text: 'Сводка для руководства',    link: '/ru/guides/executive-summary' },
      { text: 'Использование',             link: '/ru/guides/usage' },
    ],
  },
  {
    text      : 'Агенты и MCP',
    collapsed : false,
    items     : [
      { text: 'Ваши агенты',               link: '/ru/agents/team' },
      { text: 'MCP-сервер',                        link: '/ru/agents/mcp' },
      { text: 'Claude Code',                       link: '/ru/agents/claude-code' },
      { text: 'Claude Code: устранение неполадок', link: '/ru/agents/claude-code-troubleshooting' },
      { text: 'Ресурсы и события MCP',             link: '/ru/agents/mcp-realtime' },
      { text: 'Аутентификация агентов',            link: '/ru/agents/authentication' },
      { text: 'Разрешения агентов',                link: '/ru/agents/permissions' },
      { text: 'Agent Bridge',                      link: '/ru/agents/bridge' },
      { text: 'Протокол Bridge',                   link: '/ru/agents/bridge-protocol' },
      { text: 'Маршруты Bridge',                   link: '/ru/agents/bridge-routes' },
      { text: 'Управление интерфейсом',            link: '/ru/agents/ui-control' },
      { text: 'Провайдеры моделей',                link: '/ru/agents/model-providers' },
      { text: 'Доказательства и оценка',           link: '/ru/agents/ai-evaluation' },
    ],
  },
  {
    text      : 'Навыки',
    collapsed : true,
    items     : [
      { text: 'Навыки',            link: '/ru/skills/' },
      { text: 'Формат навыка',     link: '/ru/skills/format' },
      { text: 'Написание навыков', link: '/ru/skills/development' },
    ],
  },
  {
    text      : 'Плагины',
    collapsed : true,
    items     : [
      { text: 'Плагины',                link: '/ru/plugins/' },
      { text: 'Манифест',               link: '/ru/plugins/manifest' },
      { text: 'Контракты обработчиков', link: '/ru/plugins/contracts' },
      { text: 'Жизненный цикл',         link: '/ru/plugins/lifecycle' },
      { text: 'Безопасность',           link: '/ru/plugins/security' },
      { text: 'Подпись',                link: '/ru/plugins/signing' },
      { text: 'Каталоги',               link: '/ru/plugins/catalog' },
    ],
  },
  {
    text      : 'Файлы',
    collapsed : true,
    items     : [
      { text: 'Файлы хранилища',          link: '/ru/files/' },
      { text: 'Хранение файлов',          link: '/ru/files/storage' },
      { text: 'Markdown-файлы и заметки', link: '/ru/files/markdown-notes' },
    ],
  },
  {
    text      : 'Справочник',
    collapsed : false,
    items     : [
      {
        text      : 'Модели данных',
        link      : '/ru/reference/models/',
        collapsed : true,
        items     : [
          { text: 'Рабочее пространство, цели, сканирования, находки', link: '/ru/reference/models/workspace' },
          { text: 'Трафик и настройки',                     link: '/ru/reference/models/traffic' },
          { text: 'Исследовательские объекты',              link: '/ru/reference/models/research' },
          { text: 'Агенты и система',                       link: '/ru/reference/models/agents' },
        ],
      },
      {
        text      : 'Написание сигнатур',
        link      : '/ru/reference/signatures/',
        collapsed : true,
        items     : [
          { text: 'Запросы',                   link: '/ru/reference/signatures/requests' },
          { text: 'Матчеры',                   link: '/ru/reference/signatures/matchers' },
          { text: 'Экстракторы',               link: '/ru/reference/signatures/extractors' },
          { text: 'Переменные и DSL',          link: '/ru/reference/signatures/variables' },
          { text: 'Полезные нагрузки и атаки', link: '/ru/reference/signatures/attacks' },
          { text: 'Примеры',                   link: '/ru/reference/signatures/examples' },
          { text: 'Шаблоны Nuclei',            link: '/ru/reference/signatures/nuclei' },
          { text: 'Репозитории',               link: '/ru/reference/signatures/repositories' },
        ],
      },
      { text: 'Доступность',          link: '/ru/reference/accessibility' },
      { text: 'Таблицы данных',       link: '/ru/reference/tables' },
      { text: 'Локализация',          link: '/ru/reference/localization' },
      { text: 'Диагностика',          link: '/ru/reference/diagnostics' },
      { text: 'Модель угроз',         link: '/ru/reference/threat-model' },
      { text: 'Токен доступа',        link: '/ru/reference/access' },
      { text: 'Журнал аудита',        link: '/ru/reference/audit' },
      { text: 'Обращение с данными',  link: '/ru/reference/data-handling' },
      { text: 'Ключ конфигурации',    link: '/ru/reference/config-key' },
      { text: 'Действия при инцидентах', link: '/ru/reference/incident-runbook' },
      { text: 'Выпуски и цепочка поставки', link: '/ru/reference/releases' },
      { text: 'Журнал изменений',  link: '/ru/reference/changelog' },
      { text: 'Данные и резервные копии', link: '/ru/reference/backup' },
      { text: 'Соглашения API',       link: '/ru/reference/api-conventions' },
      { text: 'Лицензия',             link: '/ru/reference/license' },
      { text: 'Сторонние компоненты', link: '/ru/reference/third-party-attributions' },
      { text: 'Поддержка',            link: '/ru/support' },
    ],
  },
  {
    text      : 'Проектные заметки',
    collapsed : true,
    items     : [
      english('Рабочее пространство агента', '/design/agent-workspace'),
      english('Контекст рабочего пространства', '/design/workspace-context'),
      english('Skills Engine', '/design/skills-engine'),
      english('Intruder', '/design/intruder'),
      english('Полезные нагрузки Intruder', '/design/intruder-payloads'),
      english('Slack и Linear', '/design/integrations'),
      english('Аннотации и представления', '/design/research-annotations'),
      english('Файлы', '/design/workspace-files'),
    ],
  },
  {
    text      : 'Дорожная карта',
    collapsed : true,
    items     : [
      { text: 'Обзор', link: '/ru/roadmap/' },
      english('Статус', '/roadmap/status'),
      english('Журнал проверок', '/roadmap/verification-log'),
      english('Матрица соответствия', '/roadmap/parity-matrix'),
      english('Направление продукта', '/roadmap/product-direction'),
      english('Критерии готовности', '/roadmap/definition-of-done'),
      english('Контроль качества', '/roadmap/quality-gates'),
      english('Развитие бэкенда', '/roadmap/backend-evolution'),
      english('Ссылки', '/roadmap/references'),
      english('M0 Целостность ядра', '/roadmap/m0-core-integrity'),
      english('M1 Прокси и HTTP', '/roadmap/m1-proxy-http-workspace'),
      english('M2 Инструменты исследования', '/roadmap/m2-research-utilities'),
      english('M3 Сканер и активы', '/roadmap/m3-scanner-assets'),
      english('M4 Интеграции с баг-баунти', '/roadmap/m4-bounty-integrations'),
      english('M5 Доказательства и отчёты', '/roadmap/m5-evidence-reporting'),
      english('M6 Рабочие процессы', '/roadmap/m6-workflows-extensibility'),
      english('M7 ИИ в исследованиях', '/roadmap/m7-ai-research'),
      english('M8 Enterprise', '/roadmap/m8-enterprise'),
      english('M9 Распространение', '/roadmap/m9-distribution'),
      english('M10 Код и автономность', '/roadmap/m10-code-and-autonomy'),
    ],
  },
]
