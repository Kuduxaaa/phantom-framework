# Модели данных

На этих страницах перечислены все модели SQLAlchemy из `backend/app/models/`.
Конкретные модели наследуются от `BaseModel`, который даёт поля `id`,
`created_at` и `updated_at`. Схемой управляет Alembic (`backend/migrations/`),
а `migrations/env.py` импортирует `app.models`, чтобы собрать метаданные.

У каждой модели указано, как она доступна сейчас:

- **API**: есть REST-эндпоинты под `/api/v1` (и соответствующие
  инструменты MCP), модель используется в интерфейсе.
- **Только схема, пока не доступна**: таблица существует, но ни один
  маршрутизатор, сервис или экран её не читает и не пишет.

| Модель | Таблица | Доступ |
|---|---|---|
| [Vault](workspace.md#vault) | `vaults` | API: `/vaults` |
| [Target](workspace.md#target) | `targets` | API: `/vaults/{id}/targets` |
| [Scan](workspace.md#scan) | `scans` | API: `/vaults/{id}/scans`, `/engines` |
| ScanHypothesis, ScanResearchStep | `scan_hypotheses`, `scan_research_steps` | API: `/vaults/{id}/scans/{scan_id}/research` ([Исследование при сканировании](../../guides/scan-research.md)) |
| [Finding](workspace.md#finding) | `findings` | API: `/findings` |
| [Signature](workspace.md#signature) | `signatures` | API: `/signatures` |
| [ProxyFlow](traffic.md#proxyflow) | `proxy_flows` | API: `/vaults/{id}/flows`, `/vaults/{id}/replay` |
| [WsSession, WsFrame](traffic.md#wssession-wsframe) | `ws_sessions`, `ws_frames` | API: `/vaults/{id}/flows/{flow_id}/frames` ([Сессии WebSocket](../../guides/proxy/websocket.md)) |
| [AppSetting](traffic.md#appsetting) | `app_settings` | Косвенно: через `/proxy/settings`, `/proxy/intercept` и `/proxy/intercept/rules` |
| [ResearchAsset, AssetObservation, AssetRelation, AssetEvent, AssetSyncState](research.md#researchasset-assetobservation-assetrelation-assetevent-assetsyncstate) | `research_assets`, `asset_observations`, `asset_relations`, `asset_events`, `asset_sync_states` | API: `/vaults/{id}/assets` ([Asset Intelligence](../../guides/assets.md)) |
| [Module](research.md#module) | `modules` | Только схема, пока не доступна |
| [Workflow](research.md#workflow) | `workflows` | Только схема, пока не доступна |
| [Note, NoteFolder, NoteRevision, NoteLink](research.md#note-notefolder-noterevision-notelink) | `research_notes`, `note_folders`, `note_revisions`, `note_links`, `note_tags` | API: `/vaults/{id}/notes` ([Исследовательские заметки](../../guides/notes.md)) |
| [VaultFile, FileRevision, FileAttachment](research.md#vaultfile-filerevision) | `vault_files`, `file_revisions`, `file_tags`, `file_attachments` | API: `/vaults/{id}/files` ([Файлы хранилища](../../files/index.md)) |
| Comparison | `comparisons` | API: `/vaults/{id}/comparisons` ([Comparer](../../guides/comparer.md)) |
| [AgentToken, Agent, AgentAudit](agents.md#agenttoken-agent-agentaudit) | `agent_tokens`, `agent_token_vaults`, `agents`, `agent_audit` | API: `/connections/...` (только пользователь; [Аутентификация агентов](../../agents/authentication.md)) |
| [Модели Agent Bridge](agents.md#agent-bridge-models) | `agent_conversations`, `agent_messages`, `agent_tasks`, `agent_approvals`, `agent_events`, `workspace_contexts` | API: `/bridge/...` (агенты с правами `bridge` и пользователь; [Протокол Agent Bridge](../../agents/bridge-protocol.md)) |
| [SystemConfig](agents.md#systemconfig) | `system_configs` | Нет в схеме: таблицу не создаёт ни одна миграция |

## Страницы

| Страница | Модели |
|---|---|
| [Хранилища, цели, сканирования и находки](./workspace.md) | Vault, Target, Scan, Finding, Signature |
| [Трафик и настройки](./traffic.md) | ProxyFlow, WsSession, WsFrame, AppSetting |
| [Исследовательские объекты](./research.md) | ResearchAsset, AssetObservation, AssetRelation, AssetEvent, AssetSyncState, Module, Workflow, Note, NoteFolder, NoteRevision, NoteLink, VaultFile, FileRevision |
| [Агенты и система](./agents.md) | AgentToken, Agent, AgentAudit, модели Agent Bridge, SystemConfig |

## BaseModel

**Файл:** `base.py` · **Абстрактная:** да

| Поле | Тип | Примечания |
|---|---|---|
| `id` | Integer | Первичный ключ, индексируется |
| `created_at` | DateTime (tz) | `server_default=now()` при вставке |
| `updated_at` | DateTime (tz) | Устанавливается в `now()` при обновлении; null до первого обновления |

---

## Карта связей

```
Vault ──┬── Target ──┬── Scan ──── Finding
        │            ├── Finding
        │            └── (self: parent / children)
        ├── ProxyFlow
        ├── ResearchAsset ──┬── AssetObservation (source by id, no FK)
        │                   ├── AssetRelation (to asset FK; finding / target by id)
        │                   └── AssetEvent
        ├── AssetSyncState
        ├── Workflow
        ├── NoteFolder ── (self: parent)
        └── Note ──┬── NoteRevision
                   ├── NoteLink (kind + object id, no FK)
                   └── Tag (note_tags)

Module ──── Scan
Signature ── Finding
Finding ──── (self: duplicate_of_id, FK only)
AppSetting   (standalone key/value)
AgentToken ──┬── agent_token_vaults ── Vault
             ├── Agent
             └── AgentAudit (agent, token SET NULL; vault by id)
Vault ──┬── AgentConversation ──┬── AgentMessage (seq per conversation)
        │                       └── (agent SET NULL)
        ├── AgentTask ── (conversation, agents SET NULL)
        ├── AgentApproval ── (task, conversation CASCADE)
        └── WorkspaceContextRecord (one per vault)
AgentEvent   (vault, conversation, agent by id; ordered log)
SystemConfig (standalone, not migrated)
```

Поведение при удалении: удаление Vault удаляет его Targets, ProxyFlows,
Workflows, Notes и папки заметок (`CASCADE` в базе данных). Вместе с Vault
удаляются и его активы с наблюдениями, связями, историей и состоянием
синхронизации, а также диалоги, сообщения, задачи, подтверждения и
сохранённый контекст Bridge (события Bridge хранят простые идентификаторы и
удаляются по истечении срока хранения).
Удаление Target удаляет его Scans и Findings (связи активов с ними
отбрасываются при следующей синхронизации); заметки, которые на них
ссылаются, сохраняют ссылку, и она отображается как отсутствующая.
Удаление Scan сохраняет его Findings и обнуляет у них `scan_id`.
