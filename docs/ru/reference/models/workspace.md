# Модели данных: рабочего пространства, цели, сканирования и находки

Модели исследовательского контекста: рабочее пространство и его скоуп, цели внутри него, сканирования с их жизненным циклом, находки и сигнатуры. Часть [справочника по моделям данных](./index.md).

## Workspace

**Файл:** `workspace.py` · **Таблица:** `workspace` (одна строка, id 1) · **Доступ:** API

Исследовательская программа (программа баг-баунти или проект). Это контекст
рабочей станции: цели, сканирования, находки, трафик прокси и заметки
принадлежат одному рабочему пространству.

| Поле | Тип | Примечания |
|---|---|---|
| `name` | String(255) | Not null, индексируется |
| `platform` | Enum `PlatformType` | Not null, по умолчанию `CUSTOM` |
| `target_domain` | String(255) | Not null |
| `program_url` | String(255) | Nullable |
| `scope_rules` | JSON | Not null, по умолчанию `{"in": [], "out": []}`: списки точных хостов, суффиксов `*.`, IP-адресов или диапазонов CIDR, хранятся в каноническом виде |
| `engagement` | JSON | Nullable: правила работ (`app/core/engagement`); null разрешает всё |
| `policy_version` | Integer | Not null, по умолчанию 1; растёт при каждом изменении скоупа или правил |

AuthorizationDecision (`authorization_decisions`, `engagement.py`): одно
решение шлюза работ: `created_at`, `actor`,
`agent_id` (SET NULL), `operation` (`scan`, `attack`, `repeater`,
`replay`), `host`, `policy_version`, `outcome` (`allowed`,
`refused`), `reason`, `message`. EngagementUsage (`engagement_usage`):
запросы, отправленные за день работ в рабочем пространстве, уникальны для пары.
Атаки и сканирования хранят `agent_id`, который их запустил (SET NULL).

**Связи (backref задаются в дочерних моделях):** `targets` (1→N,
`cascade='all, delete-orphan'`), `proxy_flows` (1→N, `cascade='all,
delete-orphan'`), `workflows` (1→N). Заметки и папки заметок ссылаются на
рабочем пространстве только внешним ключом (без связи ORM).

**Методы:** `scope` (свойство) строит неизменяемый `ScopePolicy`
(`app/core/scope.py`) из `scope_rules`. `is_in_scope(domain)` — это
`scope.allows(domain)`: истина, когда совпадает хотя бы один in-шаблон и ни
один out-шаблон. `is_out_scope(domain)` — его отрицание.

Шаблоны скоупа (`app/core/scope_patterns.py`) проверяются при сохранении
рабочего пространства: `example.com` совпадает только с этим хостом, `*.example.com` —
со всеми именами под ним (кроме самого домена), `10.0.0.0/24` — со всеми
адресами диапазона. Всё более широкое, например `*example.com` (он совпал
бы и с `evilexample.com`), отклоняется с кодом 422 и индексом шаблона.
Шаблоны, сохранённые старыми версиями, ведут себя консервативно:
некорректный in-шаблон ни с чем не совпадает, некорректный out-шаблон
сохраняет прежнее совпадение по подстановке.

### `PlatformType`
`HACKERONE`, `BUGCROWD`, `INTIGRITI`, `YESWEHACK`, `CUSTOM` (хранятся
значения в нижнем регистре, например `hackerone`).

---

## Target

**Файл:** `target.py` · **Таблица:** `targets` · **Доступ:** API

Конкретный актив внутри Workspace. Модель ссылается сама на себя, поэтому
поддерживает иерархии вида домен → поддомен → эндпоинт.

| Поле | Тип | Примечания |
|---|---|---|
| `identifier` | String(512) | Not null, индексируется |
| `target_type` | Enum `TargetType` | Not null, по умолчанию `WEB` |
| `parent_id` | FK → `targets.id` | Nullable, `ON DELETE SET NULL` |
| `status` | Enum `TargetStatus` | Not null, по умолчанию `ACTIVE` |
| `is_wildcard` | Boolean | По умолчанию `False` |
| `ip_address` | String(45) | Nullable, IPv4 или IPv6 |
| `tech_stack` | JSON | Nullable |
| `risk_score` | Integer | По умолчанию `0` |
| `description` | Text | Nullable |
| `last_scanned_at` | DateTime | Nullable, UTC без часового пояса |

**Связи:** `workspace` (backref `Workspace.targets`), `children` / `parent`
(на себя, у `children` — `cascade='all, delete-orphan'`) и backref
`assets`, `scans`, `findings` (1→N, у каждой `cascade='all, delete-orphan'`).

**Методы:** `mark_scanned()` устанавливает `last_scanned_at` в `datetime.utcnow()`.

### `TargetType`
`WEB`, `API`, `MOBILE`, `NETWORK`, `CLOUD`, `OTHER`

### `TargetStatus`
`ACTIVE`, `ARCHIVED`, `BLACKLISTED`, `VULNERABLE`

---

## Scan

**Файл:** `scan.py` · **Таблица:** `scans` · **Доступ:** API

Один запуск конвейера движка против цели. Жизненный цикл задан явным
конечным автоматом. Недопустимый переход вызывает `InvalidStateError`.

| Поле | Тип | Примечания |
|---|---|---|
| `target_id` | FK → `targets.id` | Not null, индексируется, `ON DELETE CASCADE` |
| `module_id` | FK → `modules.id` | Nullable, `ON DELETE SET NULL` |
| `scan_type` | Enum `ScanType` | Not null |
| `status` | Enum `ScanStatus` | Not null, по умолчанию `QUEUED` |
| `config` | JSON | По умолчанию `{}` |
| `result_summary` | JSON | По умолчанию `{}` |
| `error_message` | Text | Nullable |
| `assets_discovered` | Integer | По умолчанию `0` |
| `findings_count` | Integer | По умолчанию `0` |
| `started_at` | DateTime (tz) | Nullable; задаётся в `start()` |
| `completed_at` | DateTime (tz) | Nullable |
| `duration_seconds` | Integer | Nullable |
| `triggered_by` | String(50) | По умолчанию `'manual'` |

**Индексы:** `ix_scan_target_status (target_id, status)`,
`ix_scan_module_type (module_id, scan_type)`.

**Связи:** `target` (backref `Target.scans`), `module` (backref
`Module.scans`), `findings` (backref из `Finding.scan`,
`passive_deletes=True`).

**Конечный автомат (`TRANSITIONS`):**

| Из | Допустимые переходы |
|---|---|
| `QUEUED` | `RUNNING`, `CANCELLED`, `FAILED` |
| `RUNNING` | `COMPLETED`, `CANCELLED`, `FAILED` |
| `PAUSED` | `CANCELLED`, `FAILED` |

`PAUSED` зарезервирован и недостижим: исполнитель не умеет ставить
сканирование на паузу (для этого нужны контрольные точки в движке
сигнатур, см. дорожную карту), поэтому ни один переход в это состояние не
ведёт и вернуться из него в `RUNNING` нельзя. Значение остаётся в
перечислении ради типа хранимого столбца и считается активным; старую
запись в этом состоянии можно только перевести в failed или cancelled —
это и делает восстановление при запуске исполнителя. У терминальных
статусов исходящих переходов нет (`tests/test_model_fixes.py`).

**Методы:** `is_active` (свойство: статус входит в `ACTIVE_STATUSES`),
`start()` (в `RUNNING`, задаёт `started_at`), `complete()`, `cancel()`,
`fail(error)`. Последние три задают `completed_at` и `duration_seconds`, а
`fail` ещё и записывает `error_message`.

**Константы модуля:** `ACTIVE_STATUSES = {QUEUED, RUNNING, PAUSED}`,
`TERMINAL_STATUSES = {COMPLETED, CANCELLED, FAILED}` (обе экспортируются из
`app.models`).

### `ScanType`
`SUBDOMAIN_ENUM` (`subdomain_enumeration`), `JAVASCRIPT_ANALYSIS`,
`SERVICE_DETECTION`, `DNS_RESOLUTION`, `PORT_SCAN`, `WEB_CRAWL`,
`TECHNOLOGY_DETECTION`, `SSL_ANALYSIS`, `VULNERABILITY_SCAN`,
`CUSTOM_SIGNATURE`, `FULL_RECON`

### `ScanStatus`
`QUEUED`, `RUNNING`, `PAUSED`, `COMPLETED`, `CANCELLED`, `FAILED`

---

## Finding

**Файл:** `finding.py` · **Таблица:** `findings` · **Доступ:** API

Обнаруженная уязвимость или проблема безопасности со статусом триажа,
доказательствами и сведениями о вознаграждении.

| Поле | Тип | Примечания |
|---|---|---|
| `scan_id` | FK → `scans.id` | Nullable, индексируется, `ON DELETE SET NULL` (находки переживают удаление сканирования; у ручных находок сканирования нет) |
| `target_id` | FK → `targets.id` | Not null, индексируется, `ON DELETE CASCADE` |
| `signature_id` | FK → `signatures.id` | Nullable, `ON DELETE SET NULL` |
| `title` | String(500) | Not null |
| `description` | Text | Nullable |
| `severity` | Enum `Severity` | Not null, индексируется, по умолчанию `INFO` |
| `status` | Enum `FindingStatus` | Not null, по умолчанию `NEW` |
| `cvss_score` | String(10) | Nullable |
| `cve_id` | String(50) | Nullable |
| `cwe_id` | String(50) | Nullable |
| `evidence` | JSON | По умолчанию `{}` |
| `remediation` | Text | Nullable |
| `affected_url` | Text | Nullable |
| `affected_parameter` | String(255) | Nullable |
| `poc` | Text | Nullable, PoC |
| `is_duplicate` | Boolean | По умолчанию `False` |
| `duplicate_of_id` | FK → `findings.id` | Nullable, `ON DELETE SET NULL`; связь ORM не задана |
| `reported_at` | DateTime (tz) | Nullable; UTC с часовым поясом (миграция `b5c8e2f41d07`) |
| `bounty_amount` | Integer | Nullable |

**Связи:** `scan` (backref `Scan.findings`), `target` (backref
`Target.findings`), `signature` (backref `Signature.findings`).

**Методы:** `mark_false_positive()`, `mark_reported()`. `mark_reported()`
устанавливает `REPORTED` и записывает `reported_at` как время UTC с
часовым поясом; при повторной отправке находки сохраняется время первой
отправки, как и в API.

### `Severity`
`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`

### `FindingStatus`
`NEW`, `TRIAGING`, `VALIDATED`, `REPORTED`, `ACCEPTED`, `RESOLVED`,
`DUPLICATE`, `FALSE_POSITIVE`, `WONT_FIX`

---

## Signature

**Файл:** `signature.py` · **Таблица:** `signatures` · **Доступ:** API

Сигнатуры обнаружения (шаблоны): что искать и как это распознать.
Встроенные сигнатуры синхронизируются из поставляемого каталога шаблонов и
доступны только для чтения. Пользовательские сигнатуры создаются и
редактируются в рабочей станции.

| Поле | Тип | Примечания |
|---|---|---|
| `name` | String(255) | Not null, индексируется (не уникально) |
| `signature_id` | String(100) | Not null, unique, индексируется |
| `signature_type` | Enum `SignatureType` | Not null |
| `version` | String(50) | Not null, по умолчанию `'1.0'` |
| `author` | String(100) | Nullable |
| `description` | Text | Nullable |
| `icon` | String(50) | Nullable |
| `severity` | String(20) | По умолчанию `'info'` (обычная строка, не перечисление `Severity`) |
| `language` | Enum `SignatureLanguage` | Not null, по умолчанию `YAML` |
| `template` | Text | Not null, тело сигнатуры |
| `matchers` | JSON | По умолчанию `[]` |
| `extractors` | JSON | По умолчанию `[]` |
| `references` | JSON | По умолчанию `[]` |
| `tags` | JSON | По умолчанию `[]` |
| `cve_id` | String(50) | Nullable |
| `cwe_id` | String(50) | Nullable |
| `is_active` | Boolean | Индексируется, по умолчанию `True` |
| `is_verified` | Boolean | По умолчанию `False` |
| `false_positive_rate` | Integer | По умолчанию `0` |
| `execution_count` | Integer | По умолчанию `0` |
| `success_count` | Integer | По умолчанию `0` |
| `category` | String(100) | Nullable, индексируется |
| `requires_auth` | Boolean | По умолчанию `False` |
| `source` | Enum `SignatureSource` | Not null, индексируется, по умолчанию `USER` |
| `source_path` | String(500) | Nullable, файл шаблона встроенной сигнатуры |
| `signature_metadata` | JSON | По умолчанию `{}` |

**Индексы:** `ix_signature_type_active (signature_type, is_active)`.

**Связи:** `findings` (backref из `Finding.signature`).

**Методы:** `increment_execution()`, `increment_success()`, `activate()`,
`deactivate()`, `success_rate` (свойство, целый процент; `0`, если
сигнатура ни разу не запускалась).

### `SignatureType`
`VULNERABILITY`, `CONFIGURATION`, `INFORMATION_DISCLOSURE`,
`TECHNOLOGY_DETECTION`, `CUSTOM`

### `SignatureSource`
`BUILTIN` (синхронизируются из шаблонов, только для чтения), `USER`

### `SignatureLanguage`
`YAML`, `JSON`
