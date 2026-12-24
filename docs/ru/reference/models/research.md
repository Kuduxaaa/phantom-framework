# Модели данных: исследовательские объекты

Активы, заметки, а также таблицы модулей и рабочих процессов, зарезервированные для следующих этапов. Часть [справочника по моделям данных](./index.md).

## ResearchAsset, AssetObservation, AssetRelation, AssetEvent, AssetSyncState

**Файлы:** `research_asset.py`, `asset_graph.py` · **Таблицы:**
`research_assets`, `asset_observations`, `asset_relations`,
`asset_events`, `asset_sync_states` · **Доступ:** REST
`/assets` и MCP `asset_*` (интерфейс в работе) ·
**Миграция:** `b7e5c3a9d2f8` (только добавляет). Полный контракт описан в
разделе [Asset Intelligence](../../guides/assets.md).

| Модель | Ключевые поля |
|---|---|
| `ResearchAsset` | `asset_type`, `key` (уникален в пределах типа), `value`, `host`, `review` (`discovered` / `accepted` / `ignored`), `scope` (`in` / `out` / `unknown`, вычисляется), `active`, `first_seen_at`, `last_seen_at`, `reviewed_at`, `observation_count`, `confidence`, `sources` JSON, `attributes` JSON, `custom_fields` JSON, `origin`, `actor` |
| `AssetObservation` | `asset_id` (cascade), `source_kind`, `source_ref` (уникален в пределах актива и вида), `source_id`, `observed_at`, `confidence`, `details` |
| `AssetRelation` | `source_asset_id` / `target_asset_id` (cascade), `relation`, `peer_kind` (`asset` / `finding` / `target`), `peer_id` (уникален в пределах источника, связи и второй стороны), `origin`, `sources`, `confidence`, `observation_count`, первое и последнее обнаружение, `details` |
| `AssetEvent` | `asset_id` (cascade), `kind`, `actor`, `details`; для каждого актива хранятся 100 последних |
| `AssetSyncState` | `flow_watermark`, `synced_at`, `rebuilt_at`, `stats` |

Типы, состояния, источники и связи — обычные строки (перечисления в
`app/core/assets/types.py`), поэтому типов enum в базе данных нет.

**Выведенная из употребления таблица `assets`.** Прежняя модель `Asset`,
привязанная к цели (`AssetType`, `AssetStatus`, глобальный SHA-256
`asset_hash`), существовала только в схеме, и в неё ничего не писалось. Её
таблица остаётся в существующих базах, не отображается на модель и
игнорируется `alembic check` (`RETIRED_TABLES`); миграция скопировала её
строки известных типов в `research_assets`.

---

## Module

**Файл:** `module.py` · **Таблица:** `modules` · **Доступ:** только схема,
пока не доступна

Переиспользуемый модуль сканера, который предполагалось динамически
загружать по `python_class`. Сканирования идут через реестр движков
(`GET /api/v1/engines`) и сейчас не создают строк Module, поэтому
`Scan.module_id` остаётся null.

| Поле | Тип | Примечания |
|---|---|---|
| `name` | String(255) | Not null, unique, индексируется |
| `display_name` | String(255) | Not null |
| `module_type` | Enum `ModuleType` | Not null |
| `version` | String(50) | Not null |
| `description` | Text | Nullable |
| `author` | String(100) | Nullable |
| `icon` | String(50) | Nullable |
| `python_class` | String(255) | Not null, путь к реализации через точку |
| `default_config` | JSON | По умолчанию `{}` |
| `required_config` | JSON | По умолчанию `[]` |
| `outputs` | JSON | По умолчанию `[]` |
| `dependencies` | JSON | По умолчанию `[]` |
| `tags` | JSON | По умолчанию `[]` |
| `is_active` | Boolean | По умолчанию `True` |
| `status` | Enum `ModuleStatus` | Nullable, по умолчанию `ACTIVE` |
| `execution_count` | Integer | По умолчанию `0` |
| `average_duration` | Integer | По умолчанию `0` |
| `success_rate` | Integer | Not null, по умолчанию `100`, диапазон от 0 до 100 |
| `documentation_url` | String(500) | Nullable |

**Связи:** `scans` (backref из `Scan.module`).

**Методы:** `increment_execution()`, `activate()`, `deactivate()`,
`record_execution(duration, success)` — обновляет скользящее среднее
длительности и сдвигает `success_rate` вверх или вниз на 1 (в пределах от
0 до 100).

### `ModuleType`
`RECONNAISSANCE`, `VULNERABILITY`, `EXPLOITATION`, `INTELLIGENCE`, `NETWORK`,
`UTILITY`, `CUSTOM`, `WEB`

### `ModuleStatus`
`ACTIVE`, `INACTIVE`, `DEPRECATED`, `TESTING`

---

## Workflow

**Файл:** `workflow.py` · **Таблица:** `workflows` · **Доступ:** только
схема, пока не доступна

Автоматические цепочки сканирований, например Subdomain Enum → DNS
Resolution → Port Scan → Vuln Scan.

| Поле | Тип | Примечания |
|---|---|---|
| `name` | String(255) | Not null, unique |
| `description` | Text | Nullable |
| `steps` | JSON | Not null, определения шагов |
| `triggers` | JSON | По умолчанию `[]` |
| `schedule` | String(100) | Nullable |
| `is_active` | Boolean | По умолчанию `True` |
| `status` | Enum `WorkflowStatus` | Nullable, по умолчанию `DRAFT` |
| `execution_count` | Integer | По умолчанию `0` |
| `last_executed_at` | DateTime | Nullable |

**Связи:** `workspace` (backref `Workspace.workflows`).

### `WorkflowStatus`
`DRAFT`, `ACTIVE`, `PAUSED`, `ARCHIVED`

---

## Note, NoteFolder, NoteRevision, NoteLink

**Файл:** `notes.py` · **Таблицы:** `research_notes`, `note_folders`,
`note_revisions`, `note_links`, `note_tags` · **Доступ:** API
([Исследовательские заметки](../../guides/notes.md))

Исследовательский блокнот. Note (`research_notes`) принадлежит рабочему пространству
(`ON DELETE CASCADE`) и, при необходимости, NoteFolder (`ON DELETE SET NULL`).

| Поле | Тип | Примечания |
|---|---|---|
| `folder_id` | FK → `note_folders.id` | Nullable, `ON DELETE SET NULL` |
| `title` | String(200) | Not null |
| `body` | Text | Not null, Markdown до 1 МиБ |
| `size`, `tasks_total`, `tasks_done` | Integer | Вычисляются из тела при сохранении |
| `pinned` | Boolean | По умолчанию `False` |
| `template` | String(16) | Nullable: `journal`, `hypothesis`, `checklist`, `timeline`, `finding` |
| `actor` | String(8) | `user` или `agent` (кто писал последним) |
| `archived_at` | DateTime (tz) | Nullable |

**Связи:** `tags` (многие ко многим с `Tag` через `note_tags`, с обеих
сторон `ON DELETE CASCADE`).

NoteFolder (`note_folders`): `parent_id` (на себя,
SET NULL), `name` String(100). NoteRevision (`note_revisions`): `note_id`
(CASCADE), `title`, `body`, `size`, `actor`, `created_at`, `updated_at`.
NoteLink (`note_links`): первичный ключ (`note_id`, `kind`, `object_id`); внешнего ключа на объект, на который ссылается заметка, нет,
поэтому удаление объекта никогда не затрагивает заметку.

Таблица `notes` из начальной схемы (поля `title`, `content`, `note_type`,
`note_tags`, `is_pinned`, `target_id`) была ранним черновиком,
которым ничто не пользовалось. Она остаётся в существующих базах, больше
не отображается на модель и игнорируется `alembic check`
(`RETIRED_TABLES` в `migrations/env.py`).

---

## ResearchFile, FileRevision

**Файл:** `research_file.py` · **Таблицы:** `research_files`, `file_revisions`,
`file_tags` · **Доступ:** API ([Файлы рабочего пространства](../../files/index.md))

ResearchFile (`research_files`) — метаданные одного файла рабочего пространства; содержимое
лежит в управляемом хранении файлов вне базы данных
([Хранение файлов](../../files/storage.md)).

| Поле | Тип | Примечания |
|---|---|---|
| `folder_id` | FK → `note_folders.id` | Nullable, `ON DELETE SET NULL`; дерево папок общее с заметками |
| `note_id` | FK → `research_notes.id` | Nullable, unique, `ON DELETE CASCADE`; задаётся для файлов Markdown, которые являются заметками |
| `name`, `name_key` | String(255) | Имя в NFC; ключ с приведённым регистром для проверки уникальности в папке |
| `extension` | String(32) | В нижнем регистре, без точки |
| `mime`, `kind` | String(127), String(16) | Определяются по байтам; вид `markdown`, `text`, `image`, `pdf`, `archive`, `executable`, `binary` |
| `size` | BigInteger | Размер текущего содержимого в байтах |
| `sha256` | String(64) | Контрольная сумма текущего содержимого |
| `storage_ref` | String(96) | `local:v<workspace>/<sha256>`; null для файлов, основанных на заметках |
| `revision`, `version` | Integer | Номер текущей ревизии; счётчик изменений для оптимистичной блокировки |
| `flags` | JSON | `executable`, `script`, `active_content`, `mime_mismatch` |
| `quarantined` | Boolean | Никогда не читается как текст и не отправляется агентам |
| `source`, `origin` | String(16), String(255) | `upload`, `created`, `duplicate`; имя загруженного файла или `file:<id>` |
| `pinned` | Boolean | Закладка (файл на основе заметки использует закладку заметки) |
| `actor`, `agent_id` | String(8), FK → `agents.id` | Кто писал последним, `SET NULL` |
| `creator`, `creator_agent_id` | String(8), FK → `agents.id` | Кто записал первым, `SET NULL` |
| `archived_at`, `trashed_at` | DateTime (tz) | Nullable |

**Связи:** `tags` (многие ко многим с `Tag` через `file_tags`, с обеих
сторон `ON DELETE CASCADE`).

FileRevision (`file_revisions`): `file_id` (CASCADE), `number` (уникален в пределах файла), `size`, `sha256`,
`storage_ref`, `mime`, `message`, `actor`, `agent_id` (SET NULL),
`created_at`. Ревизии неизменяемы и ссылаются на байты, адресуемые по
содержимому; сохранённое содержимое удаляется, только когда на него не
ссылается ни одна ревизия.

FileAttachment (`file_attachments`, `file_attachment.py`): `file_id` (SET NULL, чтобы доказательство пережило удалённый
файл), `object_kind` (`finding` или `report`), `object_id` (без внешнего
ключа; удаляется вместе с объектом), `revision` (закреплена; null для
файла заметки), `name`, `size`, `sha256`, `mime` на момент
прикрепления, `note`, `actor`, `agent_id` (SET NULL), `created_at`,
`updated_at`. Уникален для пары файла и объекта.
