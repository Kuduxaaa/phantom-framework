# Модели данных: агенты и система

Токены агентов, их идентификация и аудит, Agent Bridge и системная конфигурация. Часть [справочника по моделям данных](./index.md).

## AgentToken, Agent, AgentAudit

**Файл:** `agent.py` · **Таблицы:** `agent_tokens`, `agents`, `agent_audit` · **Миграция:** `c4e9a7f2b1d3` · **Доступ:**
REST `/api/v1/connections/...`, только пользователь; через MCP — никогда

Идентификация агентов из фазы A ([Аутентификация агентов](../../agents/authentication.md),
[Разрешения агентов](../../agents/permissions.md)).

`AgentToken` — локальный персональный токен доступа. Токены отзываются, но
никогда не удаляются.

| Поле | Тип | Примечания |
|---|---|---|
| `name`, `description` | String(120), Text | Подписи пользователя |
| `lookup` | String(12) | Unique, индексируется; часть `phm_pat_<lookup>` |
| `digest` | String(64) | `HMAC-SHA256(pepper, secret)` в hex; сам секрет никогда не хранится |
| `grants` | JSON | `{resource: [action, ...]}`, проверяется `GrantSet.parse` |
| `expires_at` | DateTime (tz) | Null — срок действия не истекает |
| `last_used_at`, `last_used_ip` | DateTime (tz), String(64) | Записывается не чаще раза в 15 с для каждого адреса |
| `revoked_at`, `revoked_reason` | DateTime (tz), String(32) | `user` или `rotated` |
| `rotated_from_id` | FK `agent_tokens.id` | `SET NULL` |

`Agent` — один клиент, использующий один токен, уникален по паре
(`token_id`, `client_key`); `client_key` — это `clientInfo.name` из
`initialize`, пустой, если клиент его не прислал.

| Поле | Тип | Примечания |
|---|---|---|
| `public_id` | String(24) | Unique, `agt_<16 base32>`; идентификатор, который использует API |
| `token_id` | FK `agent_tokens.id` | `CASCADE`; при ротации переходит на новый токен |
| `display_name` | String(120) | Берётся из `clientInfo.title` / name при первом появлении; пользователь может переименовать |
| `implementation`, `implementation_version` | String(160), String(64) | Объявляются клиентом |
| `connection_type` | String(16) | `mcp` (позже Bridge, провайдер, удалённое подключение) |
| `protocol_version` | String(32) | Объявляется в `initialize` |
| `declared_capabilities` | JSON | Возможности клиента в том виде, как он их объявил (не больше 4 КБ) |
| `status` | String(16) | Последнее записанное состояние (`connecting`, `connected`, `disconnected`); отображаемый статус вычисляется (`services/agents/status.py`) |
| `first_seen_at`, `last_seen_at`, `last_ip`, `disconnected_at` | DateTime (tz), String(64) | Активность |
| `consecutive_failures` | Integer | Неудачные или отклонённые операции подряд; при 3 и более показывается `degraded` |

`AgentAudit` — одна операция в журнале аудита. `agent_id` и `token_id` — `SET NULL`.

| Поле | Тип | Примечания |
|---|---|---|
| `actor` | String(8) | `agent`, `dev` или `user` |
| `transport` | String(16) | `mcp`, `rest`, `in-process` |
| `operation` | String(64) | Имя инструмента, шаблон URI ресурса, `initialize`, `authenticate`, `token.create`… |
| `resource`, `action` | String(24), String(16) | Проверенное право |
| `outcome`, `error_code` | String(8), String(48) | `ok`, `denied`, `error` и код ошибки |
| `object_refs` | JSON | Только аргументы `*_id` / `*_ids`; никаких других аргументов и содержимого |

Индексы: `(created_at, id)`, `(agent_id, id)`, `(id)`. Хранятся
не больше 20 000 последних строк и не дольше 90 дней.

---

## Модели Agent Bridge

**Файлы:** `bridge.py`, `bridge_work.py`, `bridge_events.py` · **Миграция:**
`d8f2a6c4e1b9` (только добавляет) · **Доступ:** REST `/api/v1/bridge/...`,
инструменты MCP для входящих ([Протокол Agent Bridge](../../agents/bridge-protocol.md))

`AgentConversation` (`agent_conversations`): `title` (200), `agent_id` (FK `agents`, `SET NULL`) или `provider_id`
(String 64, фаза D), `pinned`, `archived_at`, `share_context` (по умолчанию
true; false для диалогов, открытых агентом), `created_by_kind` /
`created_by_agent_id`, `last_seq` (увеличивается с каждым сообщением),
`last_event_id`, `last_message_at`. Индексы
`(archived_at, last_message_at)`, `(agent_id)`.

`AgentMessage` (`agent_messages`): `conversation_id` (`CASCADE`),
`seq`, `sender_kind` (`user`, `agent`, `provider`,
`system`), `sender_agent_id`, `sender_key` (`user`, `agent:<id>`,
`provider:<id>`), `type`, `content` (Text, 64 000 символов), `refs`
(ссылки в JSON), `task_id` (`SET NULL`), `delivery` (`queued`,
`delivered`, `failed`), `failed_reason`, `delivered_at`, `failed_at`,
`attempts`, `streaming`, `completed_at`, `idempotency_key` (128).
Уникальность по `(conversation_id, seq)` и `(conversation_id, sender_key,
idempotency_key)`; индекс `(delivery, conversation_id)`.

`AgentTask` (`agent_tasks`): `conversation_id` (`SET NULL`),
`requested_by_kind` / `requested_by_agent_id`, `assigned_agent_id`,
`action` (200), `instructions` (20 000), `context_refs`, `state`
(`app/core/bridge/tasks.py`), `state_reason`, `progress` (`{percent,
text}`), `result_text`, `result_refs`, `error` (`{code, message}`),
`attempts`, `max_attempts`, `lease_id` (32 hex-символа), `lease_expires_at`,
`deadline_at`, `sensitive`, `started_at`, `completed_at`,
`cancel_requested_at`. Индексы `(state)`, `(assigned_agent_id,
state)`, `(state, lease_expires_at)`.

`AgentApproval` (`agent_approvals`): `conversation_id` и
`task_id` (`CASCADE`), `message_id` (сообщение с запросом, `SET NULL`),
`requested_by_agent_id`, `operation`, `resources`, `grant`, `reason`,
`state` (`pending`, `approved`, `denied`, `expired`), `expires_at`,
`decided_at`, `decided_by` (`user`), `note`.

`AgentEvent` (`agent_events`): `id` (AUTOINCREMENT: курсор для
возобновления, никогда не используется повторно),
`conversation_id`, `agent_id` (простые идентификаторы, без внешних
ключей), `type`, `payload` (идентификаторы и небольшие поля),
`created_at`. Записывается в транзакции каждого изменения; хранятся не
больше 50 000 последних строк и не дольше 30 дней. Индексы
`(agent_id, id)`, `(created_at)`.

`WorkspaceContextRecord` (`workspace_contexts`): последний контекст
рабочего пространства, `window`,
`version`, `context` (ссылки и краткие сводки), `published_at`.

---

## AiProvider, AiUsage

**Файл:** `ai_provider.py` · **Таблицы:** `ai_providers`, `ai_usage` ·
**Миграция:** `e2a7c9f4b6d1` · **Доступ:** REST
`/api/v1/connections/providers` (только пользователь; [Провайдеры моделей](../../agents/model-providers.md))

`AiProvider`: `kind` (`openai`, `anthropic`, `deepseek`, `gemini`,
`openai_compatible`, `ollama`, `lmstudio`), `display_name`, `base_url`,
`mode` (`remote` | `local`), `local_host` / `local_port` (разрешённый
адрес назначения локального провайдера), `model`, `context_limit`,
`max_output_tokens` (2048), `timeout_seconds` (60),
`price_input_per_mtok` / `price_output_per_mtok` (nullable),
`budget_conversation_tokens` / `budget_daily_tokens` (nullable),
`enabled`, `secret_hint` (последние четыре символа, никогда не сами
учётные данные), `agent_id` (FK `agents`, `SET NULL`), `token_id`
(FK `agent_tokens`, `SET NULL`), `last_test_at` / `last_test_ok` /
`last_test_code` / `last_test_error`.

`AiUsage`: `provider_id`, `conversation_id` (простые
идентификаторы, чтобы данные об использовании пережили удаление),
`model`, `input_tokens`, `output_tokens` (как их сообщил провайдер),
`estimated_cost` (по ценам на момент запроса; null, если цены не заданы).
Индексы `(provider_id, created_at)`, `(conversation_id)`.

В фазе D также добавлены `agent_tokens.purpose` (`pat` | `provider`, по
умолчанию `pat`) и `auto_approve` (JSON-список `resource.action`),
`agent_conversations.model`, `sharing_confirmed_at`, `allowed_tools` и
`agent_messages.share_sensitive`. Откат миграции отзывает токены
провайдеров перед удалением `purpose`.

---

## SystemConfig

**Файл:** `system_config.py` · **Таблица:** `system_configs` · **Миграция:**
`e2a7c9f4b6d1` · **Доступ:** нет (её не читает ни один маршрут, инструмент
или ресурс)

Хранение конфигурации в виде пар «ключ — значение» с необязательным
шифрованием Fernet. Используется для учётных данных провайдеров моделей
(`ai_provider.<id>.credential`, группа `ai_provider_credential`, всегда
шифруются ключом конфигурации в `app/services/providers/secrets.py`).
Остальные настройки, которые сохраняет рабочая станция, хранятся в
[AppSetting](traffic.md#appsetting).

| Поле | Тип | Примечания |
|---|---|---|
| `key` | String(255) | Not null, unique, индексируется |
| `value` | Text | Not null, шифруется, если `is_encrypted` |
| `description` | String(500) | Nullable |
| `is_encrypted` | Boolean | По умолчанию `False` |
| `group` | String(100) | По умолчанию `'general'` |
| `created_at` | DateTime (tz) | Переопределяет базовый столбец: not null, `server_default=now()` |
| `updated_at` | DateTime (tz) | Переопределяет базовый столбец: not null, `server_default=now()`, `onupdate=now()` |

**Методы:** `set_value(raw_value, encrypt=False)`, `get_value()`.

Ключ Fernet берётся из переменной окружения `PHANTOM_CONFIG_KEY` (ключ
Fernet), а без неё — из файла ключа `CONFIG_KEY_FILE` (по умолчанию
`~/.phantom/config.key`), который создаётся один раз с правами 0600 при
первом использовании (`app/core/config_key.py`). Ключ определяется лениво,
никогда при импорте. Если ключ есть, но некорректен, выбрасывается
`ConfigKeyError`, а не подставляется новый ключ, поэтому значения,
зашифрованные в одном процессе, расшифровываются и после перезапуска.
Делайте резервную копию файла ключа (или сохраняйте переменную) вместе с
базой данных.
