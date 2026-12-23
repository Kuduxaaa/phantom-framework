# Формат навыка

Статус: **доступен** в бэкенде: `POST /api/v1/skills/validate`,
`/import` и `GET /api/v1/skills/{id}/export` читают и записывают этот
формат ([Skills Engine](../../en/design/skills-engine.md), на английском).

Навык хранится в базе данных Phantom с полной историей версий. Чтобы им
поделиться, его экспортируют и импортируют одним файлом `SKILL.md`:
YAML front matter, за которым следует Markdown.

## Пример

````markdown
---
id: finding-validation
name: Finding validation
summary: Confirm a suspected issue with evidence before it becomes a finding.
category: finding-validation
version: 1.2.0
applies_to:
  modules: [findings, proxy]
  objects:
    - kind: finding
      status: [new, triaging]
requires_context:
  - kind: finding
requires_grants:
  - findings.read
  - http_evidence.read
compatible_with:
  - comparer.diff
  - repeater.send
depends_on:
  - id: evidence-integrity
    version: ">=1.0"
config:
  engagement:
    type: enum
    values: [bug-bounty, pentest, audit]
    default: bug-bounty
provenance:
  author: Your Name
  origin: user
  license: MIT
checklist:
  - id: reproduce
    check: Does the behaviour reproduce from a clean session?
  - id: marker
    check: Is the effect tied to a unique marker you sent?
  - id: body
    check: Does the response body differ, not only the status code?
---

# Finding validation

Short core guidance comes first. Keep it under the core budget.

## Section: Timing-based issues

Sections are loaded only when needed.
````

## Front matter

| Ключ | Обязателен | Примечания |
|---|---|---|
| `id` | да | строчные латинские буквы, цифры и дефисы; уникален в своей области |
| `name`, `summary` | да | `summary` — не длиннее 200 символов |
| `category` | да | встроенная категория или `custom` |
| `version` | да | семантическая версия |
| `applies_to` | нет | модули, виды объектов и их состояния, технологии активов |
| `requires_context` | нет | объекты, которые должны быть открыты или выбраны |
| `requires_grants` | нет | пары `resource.action`, которые ожидает навык |
| `compatible_with` | нет | идентификаторы возможностей Phantom, на которые ссылается навык |
| `depends_on` | нет | другие навыки с диапазонами версий |
| `config` | нет | типизированные настройки: `enum`, `bool`, `int`, `string` |
| `provenance` | да | `author`, `origin`, `license`; `attribution` и `changes`, если навык основан на чужой работе |
| `checklist` | нет | упорядоченные пункты `{id, check}` |

Любой другой ключ отклоняется: навык не может содержать скрипты,
определения инструментов или шаги установки.

### Категории

`research-methodology`, `authorization-and-scope`, `defensive-appsec`,
`threat-modeling`, `secure-code-review`, `asset-classification`,
`evidence-integrity`, `finding-validation`, `severity-assessment`,
`duplicate-review`, `remediation`, `regression-verification`,
`research-memory`, `reporting`, `custom`.

### Что можно указывать в front matter

- `applies_to.modules`: модули Phantom, например `findings`, `proxy`,
  `history`, `repeater`, `reports`, `notes`, `assets`.
- `applies_to.objects` и `requires_context`: виды объектов, например
  `finding`, `flow`, `report`, `asset`, `target`, `note`, `file`, у каждого
  можно задать значения `status`.
- `requires_grants`: пары `resource.action`, которые можно выдать, например
  `findings.read`, `testing.execute`.
- `compatible_with`: возможности Phantom, например `comparer.diff`,
  `repeater.send`, `findings.update`, `report.validate`,
  `history.read`. Неизвестный идентификатор даёт предупреждение.
- `depends_on`: `{id, version}` с диапазонами вида `>=1.0`, `^1.2`,
  `~1.2`, `1.x` или `>=1.0, <2.0.0`.

## Тело

- Только Markdown. Сырой HTML показывается как текст.
- Часть до первого заголовка `## Section:` — это ядро, оно загружается,
  когда навык выбран. Делайте его коротким.
- Каждый заголовок `## Section: <name>` начинает раздел, который
  загружается по запросу.
- Ссылки `[[kind:id]]` на заметки, файлы, находки, записи трафика, отчёты и
  другие объекты разрешаются для читателя в рамках его разрешений;
  `[[skill:<id>]]` указывает на другой навык.
- В ссылках можно использовать `http`, `https` или `mailto`, якорь или
  относительный путь. Phantom никогда не загружает их содержимое.

## Ограничения

Ядро — не больше 4 000 слов, каждый раздел — не больше 6 000, весь навык —
не больше 256 КиБ, не больше 50 пунктов чек-листа и 20 зависимостей.

## Импорт

Перед сохранением импортированные файлы проходят валидацию и проверку:
схема, ограничения, ссылки и обращённые к агенту инструкции, которые
пытаются изменить его правила. Критичные находки (отмена правил агента,
обход подтверждений, сокрытие чего-либо от пользователя, отправка данных
на сторону, отключение защитных механизмов) приводят к отказу в импорте;
менее серьёзные сохраняются в версии для проверки. Ничто в навыке не может
запустить код или изменить разрешения. Для уже существующего `id` нужны
`replace` и бо́льшая версия. Файлы, экспортированные из Phantom,
импортируются без изменений.
