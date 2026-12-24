# Разрешения агентов

Статус: **реализовано для MCP** (фаза A, `25b7c50`), **для Bridge API**
(фаза B, `590b515`: права `bridge` проверяются для каждого маршрута и
хранилища, см. [протокол Agent Bridge](bridge-protocol.md)) и **для
провайдеров моделей** (фаза D, `6ba2743`: вызовы функций проходят через
ту же обёртку от имени субъекта-провайдера и требуют подтверждений, см.
«Агенты-провайдеры»).

Одна система разрешений для всех способов, которыми агент обращается к
Phantom. Аннотации инструментов (`read_only`, `destructive`, …) остаются
описательными метаданными; реально доступ ограничивает проверка выданных
прав, описанная ниже.

## Модель

Набор выданных прав сопоставляет **ресурсу** допустимые над ним
**действия** (`app/core/agents/permissions.py`). Выдать можно только
применимые действия; всё остальное отклоняется с `invalid_value`.

| Ресурс | Что охватывает | Можно выдать |
|---|---|---|
| `vault_meta` | хранилища (создание, изменение, удаление), скоуп, цели, сканирования (чтение), состояние рабочей станции | read create update delete |
| `http_evidence` | история прокси, тела, кадры WebSocket, задержанные сообщения Intercept, результаты отправки из Repeater, HAR; `delete` удаляет, очищает и прореживает историю | read create update delete export |
| `notes` | исследовательские заметки, папки, ссылки, шаблоны | read create update delete export |
| `files` | файлы хранилища: метаданные, текстовое содержимое, ревизии, папки, статистика хранения файлов; `delete` перемещает в корзину; для Markdown-файла, который является заметкой, нужно ещё соответствующее действие `notes` ([Файлы хранилища](../files/index.md)) | read create update delete export |
| `findings` | находки и их доказательства | read create update delete export |
| `payloads` | коллекции полезных нагрузок хранилища и чтение глобальной библиотеки | read create update delete export |
| `payloads_global` | изменение глобальных коллекций полезных нагрузок (общих для всех хранилищ) | read create update delete export |
| `reports` | подготовка отчётов, комментарии, проверка, предпросмотр; `update` также завершает и переоткрывает отчёт, `export` формирует файл | read create update delete export |
| `workspace` | теги, закладки, сохранённые представления, вкладки Repeater, сравнения, активы | read create update delete |
| `sensitive` | немаскированные значения, если политика маскирования пользователя разрешает раскрытие | read |
| `testing` | повторная отправка, отправка из Repeater, решения в Intercept, запуск и остановка прокси, сканирования, Intruder, сигнатуры, настройки прокси и перехвата | read create update delete execute |
| `bridge` | диалоги, сообщения, задачи, подтверждения, события, контекст рабочего пространства (Bridge API и инструменты MCP для входящих; `delete` пока ничем не используется); `execute` позволяет агенту открывать, подсвечивать, выделять и переходить в вашем окне ([Управление интерфейсом](ui-control.md)) | read create update delete execute |
| `skills` | чтение библиотеки навыков, подсказок и содержимого навыков ([Навыки](../skills/index.md)); создание, редактирование, включение и импорт навыков — действия пользователя, поэтому больше ничего выдать нельзя | read |

Доступ ИИ **глобальный**: токены, созданные в «Настройки → ИИ и агенты»,
действуют во всех хранилищах, включая созданные позже, а провайдеры
моделей работают в любом хранилище. Бэкенд по-прежнему поддерживает
токен, ограниченный списком хранилищ (созданный через API или до этого
изменения); такой токен сохраняет своё ограничение, а в «Настройки → ИИ и
агенты → Доступ» есть кнопка «Разрешить все хранилища».

## Пресеты

`app/core/agents/presets.py`. Пресет — лишь отправная точка: токен хранит
получившиеся права, а интерфейс показывает токен, права которого не
совпадают ни с одним пресетом, как «Свой набор».

| Пресет | Права |
|---|---|
| **Только чтение** (по умолчанию) | `read` на `vault_meta`, `http_evidence`, `notes`, `files`, `findings`, `payloads`, `reports`, `workspace`, `skills`; `bridge` — read и create. Ничего на `sensitive`, `testing`, `payloads_global`; без экспорта и удаления. |
| **Исследовательский ассистент** | Только чтение, плюс read, create, update на `notes`, `files`, `findings`, `payloads`, `workspace`, `bridge` и `bridge.execute` (управление интерфейсом). Без тестирования, удаления, экспорта и секретов. |
| **Напарник по тестированию** (`testing_partner`) | Исследовательский ассистент, плюс read, create, update на `reports` и read, create, update, execute на `testing`: Repeater, Intruder и сканирования в скоупе. Выбран по умолчанию при подключении модели, которая спрашивает перед каждым изменением и проверкой. Без удаления, экспорта и секретов. |
| **Подготовка отчётов** | Только чтение, плюс read, create, update на `reports`, `notes`, `bridge`; read и update на `findings` (триаж). Без тестирования, удаления, экспорта и секретов. |
| **Полный доступ** (`full_access`; прежний ключ `full_research` по-прежнему принимается) | Буквально каждое выдаваемое действие на каждом ресурсе: `testing.execute`, `sensitive.read`, `payloads_global`, все удаления и экспорты, создание, изменение (включая скоуп) и удаление хранилищ, удаление, очистка и прореживание истории, завершение, переоткрытие и экспорт отчётов, `bridge.execute`. Отклоняется только то, что подпадает под жёсткие правила ниже. |

## Применение

- Каждый инструмент и ресурс MCP объявляет `requires=(Resource, Action)`
  и откуда берётся его хранилище (`app/mcp/enforcement.py`). Регистрация
  без этого вызывает `TypeError`; тест
  `test_every_capability_declares_a_requirement` проверяет все инструменты
  и ресурсы, а матрица соответствия показывает требование рядом с каждой
  возможностью. Требование также публикуется клиентам как
  `_meta["phantom/requires"]` в `tools/list` и `resources/list`.
- Источники хранилища: `argument` (`vault_id` вызова; нет, если он не
  передан), `proxy` (хранилище, в которое пишет работающий прокси:
  инструменты перехвата, `proxy_stop`), `all` (изменения на уровне всей
  рабочей станции: `vault_create`, запись сигнатур,
  `proxy_settings_update`, `intercept_rules_set`; им нужен токен на все
  хранилища, иначе отказ с причиной `all_vaults`), `none` (сведения о
  рабочей станции: `system_info`, `proxy_status`, чтение настроек).
- Обёртка (`Toolkit.guarded`) получает субъекта, проверяет хранилище и
  выданное право, запускает инструмент, а затем пишет одну строку аудита
  в собственной сессии — транзакция инструмента не затрагивается, а сбой
  аудита никогда не меняет результат.
- Списки без `vault_id` фильтруются: `vault_list` и `phantom://vaults`
  показывают только разрешённые хранилища.
- Коллекции полезных нагрузок без хранилища составляют глобальную
  библиотеку: для создания, изменения или удаления такой коллекции нужно
  `payloads_global`, для чтения — `payloads.read`. Глобальная коллекция,
  к которой обращаются из хранилища (передан `vault_id`), повторно
  проверяется в сервисах полезных нагрузок
  (`PayloadAccess.guard_global`), которые знают владельца коллекции.
- Раскрытие: чтобы раскрыть значение, нужно, чтобы это разрешала
  MCP-политика пользователя, **и** право `sensitive.read`. С
  `reveal_secrets` и без права вызов отклоняется; если политика в режиме
  `reveal`, а права нет, результаты остаются замаскированными. Политика
  пользователя — потолок, выше которого выданное право не поднимается.
- Отклонённый вызов завершается с `permission_denied` и
  `details = {resource, action, vault_id, reason}`, где `reason` — одно из
  `grant`, `vault`, `all_vaults`.

Требование каждой возможности (сгенерировано из реестра):

| Требование | Инструменты и ресурсы |
|---|---|
| `vault_meta.read (none)` | `system_info`, `vault_list`, `proxy_status`, `proxy_settings_get`, `proxy_ca_certificate`, `proxy_capture_get`, `proxy_retention_get`, `phantom://vaults`, `phantom://proxy/status` |
| `vault_meta.read` | `vault_get`, `scope_entries`, `engagement_get`, `engagement_decisions`, `target_list`, `target_get`, `scan_list`, `scan_get`, `scan_logs`, `phantom://vault/{vault_id}`, `phantom://vault/{vault_id}/scan/{scan_id}`, `phantom://vault/{vault_id}/scope` |
| `vault_meta.create` / `update` / `delete` | `target_create`; `vault_update` (только сужение скоупа: добавить включение или снять исключение может только пользователь), `scope_exclude`, `scope_entry_remove`, `target_update`; `vault_delete`, `target_delete`; `vault_create` требует всех хранилищ, и хранилище начинает с выключенным активным тестированием |
| `http_evidence.read` | `flow_list`, `flow_hosts`, `flow_get`, `flow_body`, `flow_stats`, `flow_prune` (только предпросмотр), `ws_frames_list`, `ws_frame_get`, `repeater_sends_list`, `repeater_send_get`, `collection_list`, `collection_get`, `sequencer_analyze`, `phantom://vault/{vault_id}/flows/recent`; хранилище прокси: `intercept_get`, `intercept_list`, `intercept_get_item`, `phantom://intercept/queue` |
| `http_evidence.create` / `update` / `delete` / `export` | `flow_import_har`; `collection_create`, `collection_add`; `flow_clear`, `flow_delete`, `flow_prune_apply` (все разрушающие); `flow_export_har` |
| `findings.*` | `finding_list`, `finding_get`, `finding_history`, `finding_duplicates`, `phantom://vault/{vault_id}/findings` (чтение); `finding_create`; `finding_update`, `finding_batch_update`, `finding_request_link`; `finding_delete` |
| `notes.*` | `note_list`, `note_get`, `note_backlinks`, `note_graph`, `note_folder_list`, `note_templates` (чтение); `note_create`; `note_update` |
| `files.*` | read: `file_list`, `file_get`, `file_read`, `file_revisions`, `file_folder_list`, `file_stats`, `file_attachments`; create: `file_create`, `file_folder_create`; update: `file_update`, `file_write`, `file_attach`, `file_detach` (последним двум нужны ещё `findings.update` или `reports.update`); delete: `file_delete` (в корзину). Markdown-файлам, за которыми стоят заметки, нужны ещё `notes.read` / `create` / `update` для чтения, создания, записи и перемещения в корзину. |
| `payloads.*` | read: `payload_collection_list`, `payload_collection_get`, `payload_categories`, `payload_items_list`, `payload_import_preview`; create: `payload_collection_create`, `payload_collection_duplicate`, `payload_items_append`, `payload_import`; update: `payload_collection_update`, `payload_collection_archive`, `payload_items_update`, `payload_items_normalize`; delete: `payload_collection_delete`, `payload_items_delete`; export: `payload_export` |
| `reports.*` | read: `report_templates`, `report_list`, `phantom://vault/{vault_id}/reports`, `report_get`, `report_section_revisions`, `report_validate`, `report_render`; create: `report_create`, `report_section_add`, `report_comment_add` (отчёт может ссылаться только на то, что токен читает: находкам нужен `findings.read`, встроенным заметкам `notes.read`, запросам-доказательствам `http_evidence.read`; без последнего автоматические доказательства пропускаются); update: `report_section_update`, `report_status` (отправка на проверку, завершение, переоткрытие); export: `report_export` (чтобы оставить секреты в файле, нужны ещё `sensitive.read` и политика экспорта, которая это разрешает) |
| `workspace.*` | read: `phantom://vault/{vault_id}/assets`, `session_profile_list`, `tag_list`, `annotation_get`, `view_list`, `repeater_tab_list`, `repeater_tab_get`, `comparison_list`, `comparison_get`, `asset_list`, `asset_search`, `asset_get`, `asset_graph`, `asset_import_preview`, `workflow_list`, `workflow_options`; create: `tag_create`, `view_create`, `repeater_tab_create`, `comparison_create`, `asset_create`, `workflow_create` (всегда выключен); update: `tag_update`, `annotation_set`, `annotation_batch`, `view_update`, `repeater_tab_update`, `asset_sync`, `workflow_update`; delete: `tag_delete`, `view_delete` |
| `testing.read` | `scan_research`, `attack_estimate`, `attack_get`, `attack_results`, `attack_result_get`; без хранилища: `engine_list`, `signature_list`, `signature_get`, `signature_validate`, `intercept_rules_get`, `intercept_rules_test`, `match_replace_get`, `match_replace_test` |
| `testing.execute` | `flow_replay`, `repeater_send`, `scan_start`, `scan_steer`, `scan_pause`, `scan_resume`, `scan_cancel`, `session_profile_check`, `proxy_start`, `proxy_set_vault`, `attack_start`, `attack_pause`, `attack_cancel`; хранилище прокси: `proxy_stop`, `intercept_update`, `intercept_forward`, `intercept_drop`, `intercept_release_all` |
| `testing.create` / `update` / `delete` | `attack_create`; все хранилища: `signature_create`, `signature_update`, `signature_set_active`, `proxy_settings_update`, `intercept_rules_set`, `signature_delete`; `scan_delete` |
| `bridge.read (none)` | `bridge_inbox`, `workspace_context_get`, `phantom://bridge/inbox` (сервисы проверяют хранилище каждого диалога) |
| `bridge.create (none)` / `bridge.update (none)` | `bridge_reply`; `task_claim`, `task_update` |
| `skills.read` | `skill_list`, `skill_suggest`, `skill_get` |
| `bridge.execute` | `ui_open`, `ui_highlight`, `ui_select`, `ui_navigate`, плюс право на чтение того, что они показывают ([Управление интерфейсом](ui-control.md)) |

`testing.execute` дополняет, а не заменяет существующие защиты: проверки
скоупа, защиту управления рабочей станцией (`app/mcp/guards.py`),
политику Intruder для агентов и квоты.

## Жёсткие правила, которые не отменяет никакое право

Только то, что позволило бы агенту расширить собственный доступ или выйти
за пределы рабочей станции. Это применяется в сервисах через
`in_agent_call()` и через маршруты, доступные только пользователю,
независимо от выданных прав (список также отдаёт
`GET /connections/permissions`, `app/core/agents/rules.py`):

- создание, изменение, ротация и отзыв токенов и их прав — своих или
  чужих;
- добавление, изменение и удаление провайдеров моделей, их ключей, прав
  и списка «Разрешено без подтверждения»;
- переименование, отключение и удаление подключённых агентов;
- включение и выключение MCP-сервера;
- изменение политик приватности: политик маскирования для MCP и экспорта,
  политики Intruder для агентов и политики хранения истории;
- отправка чего-либо во внешнюю программу или на внешнюю платформу;
- создание, изменение, включение, выключение, импорт и удаление навыков
  (агенты их только читают, и навык никогда ничего не выдаёт).

После переработки раздела «ИИ и агенты» следующее — это **права, а не
жёсткие правила**: сужение скоупа хранилища (`vault_meta.update`;
расширять его может только пользователь),
создание и удаление хранилищ (`vault_meta.create` / `delete`), удаление,
очистка и реальное прореживание перехваченной истории
(`http_evidence.delete`), завершение и переоткрытие отчёта
(`reports.update`) и его экспорт (`reports.export`). Без права они
отклоняются с `permission_denied`, как любое другое действие; сервисы
тоже проверяют их (`require(...)`), так что ни один путь не обходит
проверку права.

Кроме того, агенты не могут добраться до другого хранилища через
глобальную коллекцию (запись требует `payloads_global`) или превратить
содержимое в полномочия: права читаются только из базы данных и никогда —
из аргументов инструментов, перехваченного трафика, заметок или
сообщений.

## Агенты-провайдеры

Провайдер моделей ([Провайдеры моделей](model-providers.md)) — это агент
в реестре (`connection_type = provider`), права которого хранятся на
внутреннем токене (`purpose = provider`; такой токен никогда не выдаётся,
и аутентификация его отклоняет).

- Права выбираются в «Настройки → ИИ и агенты» («Добавить подключение» →
  «Стандартный ИИ» или вкладка «Доступ») так же, как для токена (пресет
  или матрица); по умолчанию — **Только чтение**. Провайдер имеет доступ
  ко всем хранилищам, но каждый ход действует только в хранилище своего
  диалога (`vault_ids = {vault}`, транспорт `provider`), а `vault_id`
  принудительно подставляется в каждый вызов.
- Служебную часть Bridge для провайдера выполняет сам Phantom, поэтому у
  его субъекта всегда есть `bridge` read, create и update; инструменты
  Bridge модели никогда не предлагаются.
- Предлагаются: инструменты, хранилище которых задаётся аргументом
  `vault_id`, и чтение сведений о рабочей станции (источник `none`).
  Никогда не предлагаются инструменты с источником `all` (изменения на
  уровне всей рабочей станции, включая `vault_create`, потому что
  субъект хода держит только хранилище диалога) и `proxy` (хранилище
  работающего прокси). Внутри своего хранилища провайдер с
  соответствующими правами может сузить скоуп или удалить хранилище
  (`vault_update`, `vault_delete`).
- **Разрешено без подтверждения** (`agent_tokens.auto_approve`, хранится
  вместе с правами): список выданных ключей `resource.action`, кроме
  `read`. Всё остальное сверх чтения, каждый open-world-инструмент и
  каждый разрушающий инструмент ждут подтверждения в диалоге, если их
  ключ не разрешён без подтверждения (в интерфейсе есть «Выбрать все» и
  «Снять все»; разрушающие ключи выделены акцентным цветом). При сужении
  прав потерянные ключи удаляются; изменение прав останавливает работу
  провайдера так же, как правка токена.
- Жёсткие правила действуют без изменений; изменение скоупа, напротив, —
  обычный вызов `vault_meta.update` (требует подтверждения, если не
  разрешено без подтверждения).

## Аудит

Каждый вызов инструмента и каждое чтение ресурса пишут одну строку
`agent_audit`: исполнитель (`agent`, `dev` или `user` для управления
подключениями), агент, токен, хранилище, транспорт (`mcp`, `rest`,
`provider`), операция (имя инструмента или шаблон URI ресурса),
фактически проверенные ресурс и действие, исход (`ok`, `denied`,
`error`), код ошибки и идентификаторы объектов (только аргументы `*_id` /
`*_ids`). Никаких других аргументов, содержимого или учётных данных.
Записываются также `initialize`, отклонённые аутентификации (истёкший,
отозванный токен), создание, изменение, ротация и отзыв токенов и
отключение агента. Журнал ограничен по размеру: каждые 200 строк
удаляются строки сверх 20 000 самых новых и строки старше 90 дней.

## Соответствие прежнему поведению агентов

| Раньше | Сейчас |
|---|---|
| Записи заметок, аннотаций, полезных нагрузок с отметкой `agent` | отметка по-прежнему ставится по субъекту; нужно create или update на `notes` / `workspace` / `payloads` |
| Запись в глобальные коллекции полезных нагрузок | `payloads_global.<action>` |
| `flow_replay`, `repeater_send`, `intercept_forward`, `scan_start`, `attack_start` | `testing.execute` плюс существующие защиты |
| Инструменты подготовки отчётов | `reports.create` / `update` |
| Завершение, переоткрытие, экспорт отчётов; удаление, очистка, прореживание истории | `reports.update` / `reports.export`; `http_evidence.delete` (жёсткие правила до переработки «ИИ и агенты») |
| Изменение скоупа хранилища | `vault_meta.update` (жёсткое правило в фазах A–D) |
| Запись политик, токены, провайдеры, переключатель MCP | по-прежнему отклоняются (жёсткие правила) |
| Пресет Full research | Полный доступ (старый ключ принимается) |
