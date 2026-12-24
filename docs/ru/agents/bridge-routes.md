# Маршруты Agent Bridge

Все маршруты Bridge API (`/api/v1/bridge`), их тела запросов и ответы.
Правила, состояния и события: [Протокол Agent Bridge](bridge-protocol.md).
Схемы находятся в `backend/app/schemas/bridge/`.

## Объекты

**Participant** `{kind: "user" | "agent" | "provider" | "system", agent_id: "agt_…" | null}`

**Ref** `{kind, id, revision_id?}`: `kind` — одно из `workspace`, `target`,
`scan`, `flow`, `ws_session`, `ws_frame`, `repeater_send`, `note`,
`note_folder`, `file`, `finding`, `report`, `report_section`,
`payload_collection`, `asset`, `comparison`, `repeater`, `repeater_tab`,
`tag`, `view`, `attack`, `conversation`, `message`, `task`, `skill`; `id` —
число или строка длиной от 1 до 64 символов. Ссылка `skill` (`skills.read`) —
навык, выбранный пользователем для сообщения; агент загружает его через
`skill_get`.

**Conversation**

```json
{ "id": 3, "title": "Login review", "agent_id": "agt_…", "provider_id": null,
  "pinned": false, "archived_at": null, "share_context": true,
  "created_by": {"kind": "user", "agent_id": null},
  "created_at": "…", "updated_at": "…", "last_seq": 12, "last_event_id": 4810, "last_message_at": "…" }
```

**Message**

```json
{ "id": 41, "conversation_id": 3, "seq": 12,
  "sender": {"kind": "agent", "agent_id": "agt_…"}, "type": "text",
  "content": "Markdown", "refs": [{"kind": "flow", "id": 812}], "task_id": null,
  "delivery": "queued" | "delivered" | "failed", "failed_reason": null,
  "streaming": false, "attempts": 0,
  "created_at": "…", "delivered_at": null, "failed_at": null, "completed_at": "…" }
```

**Task**

```json
{ "id": 7, "conversation_id": 3,
  "requested_by": {"kind": "user", "agent_id": null}, "assigned_agent_id": "agt_…",
  "action": "summarise traffic", "instructions": "", "context_refs": [],
  "state": "running", "state_reason": "started",
  "progress": {"percent": 40.0, "text": "reading"}, "result_text": null, "result_refs": [], "error": null,
  "attempts": 1, "max_attempts": 3, "lease_expires_at": "…", "deadline_at": null, "sensitive": false,
  "created_at": "…", "updated_at": "…", "started_at": "…", "completed_at": null, "cancel_requested_at": null }
```

Id аренды приходит только в ответе на взятие задачи.

**Approval**

```json
{ "id": 2, "conversation_id": 3, "task_id": 7, "message_id": 44,
  "requested_by": {"kind": "agent", "agent_id": "agt_…"},
  "operation": "Replay request #812 with a modified token", "resources": [{"kind": "flow", "id": 812}],
  "grant": "testing.execute", "reason": "…", "state": "pending" | "approved" | "denied" | "expired",
  "expires_at": "…", "decided_at": null, "decided_by": null, "note": null, "created_at": "…" }
```

**Event** `{id, type, conversation_id, created_at, data}`, где
`data` — сохранённые данные события плюс приложенный объект
([Протокол Agent Bridge](bridge-protocol.md#events)).

## Рукопожатие и диалоги

| Маршрут | Тело / параметры | Ответ |
|---|---|---|
| `POST /hello` | `{protocol, client: {name, version?}, capabilities: []}` | `200` hello ([Протокол Agent Bridge](bridge-protocol.md#handshake)); `426` |
| `GET /conversations` | `search`, `pinned`, `archived` (false), `offset` (0), `limit` (50, максимум 200) | `{items: [Conversation], next_offset}`: сначала закреплённые, затем по последнему сообщению |
| `POST /conversations` | `{title?, agent_id?, provider_id?, share_context?}` | `201` Conversation. Пользователь указывает агента или провайдера (`share_context` по умолчанию true); диалог агента — с самим собой (по умолчанию false) |
| `GET /conversations/{id}` | | Conversation |
| `PATCH /conversations/{id}` | `{title?, pinned?, archived?, share_context?}` (только пользователь) | Conversation |
| `GET /conversations/{id}/messages` | `after_seq` (0), `limit` (50, максимум 200) | `{items: [Message], next_after_seq}` в порядке `seq`; доставляет сообщения, стоящие в очереди для агента-получателя |
| `POST /conversations/{id}/messages` | заголовок `Idempotency-Key`; `{type?, content, refs?, task_id?, streaming?}` | `201` Message, `200` при повторном ключе; `409` для архивного диалога |

## Сообщения

| Маршрут | Тело | Ответ |
|---|---|---|
| `POST /messages/ack` | `{message_ids: [..]}` (агенты) | `{delivered: [ids that changed]}` |
| `POST /messages/{id}/fail` | `{reason}` (агент-получатель; `[a-z0-9_.-]`) | Message |
| `POST /messages/{id}/retry` | (только пользователь, неудавшиеся сообщения пользователя) | Message, снова в `queued` |
| `POST /messages/{id}/deltas` | `{text, offset?}` (отправитель потокового сообщения) | `{message_id, offset, length}` |
| `POST /messages/{id}/finalize` | `{content?}` (отправитель) | Message с полным текстом |

## Задачи

| Маршрут | Тело / параметры | Ответ |
|---|---|---|
| `GET /tasks` | `state` (можно повторять), `conversation_id`, `limit` | `[Task]`, сначала новые |
| `POST /tasks` | `{conversation_id?, assigned_agent_id?, action, instructions?, context_refs?, max_attempts? (1..10), deadline_at?, sensitive?}` | `201` Task (`queued`) |
| `GET /tasks/{id}` | | Task |
| `POST /tasks/{id}/claim` | `{lease_seconds?}` или без тела (агенты) | `{task, lease_id, lease_expires_at}`; `409`, если задача уже взята |
| `POST /tasks/{id}/progress` | `{lease_id, percent?, text?}` | Task |
| `POST /tasks/{id}/complete` | `{lease_id, result_text?, result_refs?}` | Task |
| `POST /tasks/{id}/fail` | `{lease_id, error: {code, message?}}` | Task |
| `POST /tasks/{id}/cancel` | (пользователь или агент, создавший задачу) | Task |
| `POST /tasks/{id}/pause`, `/resume` | (только пользователь) | Task |

## Подтверждения

| Маршрут | Тело / параметры | Ответ |
|---|---|---|
| `GET /approvals` | `state` (можно повторять), `limit` | `[Approval]`, сначала новые; агент видит только свои |
| `POST /approvals` | `{conversation_id?, task_id?, lease_id?, operation, resources?, grant?, reason?, expires_in?}` (агенты) | `201` Approval |
| `GET /approvals/{id}` | | Approval |
| `POST /approvals/{id}` | `{decision: "approve" | "deny", note?}` (только пользователь) | Approval; `409`, если решение уже принято |

## События и контекст

| Маршрут | Параметры / заголовки | Ответ |
|---|---|---|
| `GET /events` | `after`, `Last-Event-ID` | `text/event-stream` |
| `GET /events/poll` | `after`, `wait` (0..25 с), `Last-Event-ID` | `{events: [Event], cursor, reset}` |
| `GET /context` | `window?`, `conversation_id?` | `{window, version, updated_at, shared, untrusted: true, redacted, notice, context}` ([Design: Workspace Context Service](../../en/design/workspace-context.md), на английском) |
