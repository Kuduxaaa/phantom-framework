# Модели данных: трафик и настройки

Перехваченный трафик HTTP и WebSocket и настройки в виде пар «ключ — значение». Часть [справочника по моделям данных](./index.md).

## ProxyFlow

**Файл:** `proxy_flow.py` · **Таблица:** `proxy_flows` · **Доступ:** API

Один обмен HTTP-запросом и ответом в истории хранилища, перехваченный
прокси или отправленный инструментом повторной отправки. Как записи
трафика перехватываются и отображаются, описано в разделе
[HTTP-история](../../guides/proxy/history.md#what-is-captured).

| Поле | Тип | Примечания |
|---|---|---|
| `vault_id` | FK → `vaults.id` | Not null, индексируется, `ON DELETE CASCADE` |
| `source` | Enum `FlowSource` | Not null, по умолчанию `PROXY` |
| `method` | String(16) | Not null |
| `scheme` | String(8) | Not null, `http` или `https` |
| `host` | String(255) | Not null, индексируется |
| `port` | Integer | Not null |
| `path` | Text | Not null |
| `query` | Text | Nullable, сырая строка запроса без `?` |
| `http_version` | String(16) | Nullable |
| `request_headers` | JSON | По умолчанию `[]`, упорядоченные пары `[name, value]` |
| `request_body` | LargeBinary | Nullable, сырые байты до `PROXY_BODY_LIMIT`, кодирование содержимого сохраняется |
| `request_size` | Integer | По умолчанию `0`, полный размер, переданный по сети |
| `request_truncated` | Boolean | По умолчанию `False` |
| `status_code` | Integer | Nullable, индексируется; null, если ответ не пришёл |
| `response_headers` | JSON | По умолчанию `[]`, упорядоченные пары `[name, value]` |
| `response_body` | LargeBinary | Nullable, как у запроса |
| `response_size` | Integer | По умолчанию `0` |
| `response_truncated` | Boolean | По умолчанию `False` |
| `mime_type` | String(255) | Nullable, `Content-Type` ответа без параметров |
| `duration_ms` | Integer | Nullable |
| `in_scope` | Boolean | Not null, индексируется, по умолчанию `False`; задаётся по скоупу хранилища в момент перехвата |
| `error` | Text | Nullable, например `Dropped in intercept` |
| `intercepted` | Boolean | Not null, по умолчанию `False` (серверное значение по умолчанию `false`): одна из сторон удерживалась в перехвате |
| `edited` | Boolean | Not null, по умолчанию `False` (серверное значение по умолчанию `false`): удержанная сторона была изменена перед отправкой |
| `kind` | String(16) | Not null, по умолчанию `http` (серверное значение по умолчанию): `websocket` для рукопожатия сессии WebSocket ([Сессии WebSocket](../../guides/proxy/websocket.md)) |

Сохраняются всегда те сообщения, которые были реально отправлены.

**Индексы:** `ix_flow_vault_id_desc (vault_id, id)` для постраничного вывода от новых к старым; `ix_flow_vault_created (vault_id, created_at)` для хранения по возрасту ([Фильтры перехвата, лимиты тела и срок хранения](../../guides/proxy/capture.md)).

**Связи:** `vault` (backref `Vault.proxy_flows`, `cascade='all,
delete-orphan'`, `passive_deletes=True`).

**Свойства:** `url` — абсолютный URL с нестандартным портом и строкой
запроса.

### `FlowSource`
`PROXY` (`proxy`, перехвачено прокси), `REPLAY` (`replay`, отправлено
инструментом повторной отправки)

### `FlowKind`
`HTTP` (`http`), `WEBSOCKET` (`websocket`); хранится значение.

---

## WsSession, WsFrame

**Файл:** `websocket.py` · **Таблицы:** `ws_sessions`, `ws_frames` · **Доступ:** API ([Сессии WebSocket](../../guides/proxy/websocket.md))

`WsSession` (BaseModel) — сводка по одной сессии WebSocket: `flow_id`
(FK → `proxy_flows.id`, unique, `ON DELETE CASCADE`), `client_frames`,
`server_frames`, `client_bytes`, `server_bytes`, `stored_bytes`,
`dropped_frames` (целые числа, серверное значение по умолчанию `0`),
`extensions`, `protocol` (String(255)), `opened_at`, `closed_at`
(DateTime tz), `close_code`, `close_reason`, `closed_by`
(`client`/`server`), `error`.

`WsFrame` (простой `Base`, без отметок создания и изменения) — одно
сообщение: `flow_id` (FK → `proxy_flows.id`, `ON DELETE CASCADE`), `seq`,
`direction` (String(8)), `opcode` (SmallInteger, номер по RFC 6455),
`payload` (LargeBinary, nullable), `size`, `wire_size`, `truncated`,
`masked`, `compressed`, `inflated`, `fragments`, `close_code`,
`close_reason`, `observed_at` (DateTime tz, not null).

**Ограничения и индексы:** `uq_ws_frame_flow_seq (flow_id, seq)` для
постраничного вывода по ключу; `ix_ws_frame_flow_direction (flow_id, direction, seq)`.

---

## AppSetting

**Файл:** `app_setting.py` · **Таблица:** `app_settings` · **Доступ:**
косвенный

Сохранённая настройка рабочей станции: JSON-значение под ключом с точками.
Сохранённые значения имеют приоритет над значениями по умолчанию из
окружения. Чтение и запись идут через `SettingService`
(`app/services/setting_service.py`) и `AppSettingRepository`. Общего
эндпоинта для настроек нет.

| Поле | Тип | Примечания |
|---|---|---|
| `key` | String(128) | Not null, unique, индексируется |
| `value` | JSON | Not null |

Используемые ключи:

| Ключ | Кто записывает | Значение |
|---|---|---|
| `proxy.listen` | `PUT /api/v1/proxy/settings` | `{"host": str, "port": int}` |
| `proxy.intercept` | `PUT /api/v1/proxy/intercept` | Логические `{"requests", "responses", "in_scope_only"}` (сам переключатель не сохраняется) |
| `proxy.intercept.rules` | `PUT /api/v1/proxy/intercept/rules` | Упорядоченный список правил фильтра перехвата |
| `proxy.capture` | `PUT /api/v1/proxy/capture` | Фильтр перехвата, правила и лимиты тела ([Фильтры перехвата, лимиты тела и срок хранения](../../guides/proxy/capture.md)) |
| `proxy.retention` | `PUT /api/v1/proxy/retention` | Политика хранения истории ([Фильтры перехвата, лимиты тела и срок хранения](../../guides/proxy/capture.md#retention-proxy-retention)) |
