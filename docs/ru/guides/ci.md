# Конвейеры (CI/CD)

Конвейер может отправлять результаты проверок безопасности в Phantom и
спрашивать, можно ли выпускать сборку. Оба действия используют REST API
по адресу `http://127.0.0.1:8000`, с [токеном доступа](../reference/access.md),
если он задан.

## Одна команда

[`ci/phantom_ci.py`](https://github.com/Kuduxaaa/phantom-framework/blob/main/ci/phantom_ci.py)
отправляет результаты и проверяет политику за один шаг. Это один файл для
Python 3.9 или новее без установки зависимостей; скопируйте его в репозиторий.

```bash
export PHANTOM=https://phantom.example.com PHANTOM_TOKEN=...
python ci/phantom_ci.py results.sarif --target app.example.com --save --fail-on high
```

| Код выхода | Значение |
|---|---|
| 0 | Сборку можно выпускать |
| 1 | Политика нарушена; находки перечислены |
| 2 | Проверка не выполнилась, это никогда не считается успехом |

Добавьте `--fail-on-exploited`, чтобы останавливаться на любой CVE из списка
эксплуатируемых CISA. Нужна база CVE, загруженная один раз в настройках; без
неё код выхода 2.

Без `--save` результаты только просматриваются и на политику не влияют.
`--target` задаёт цель для результатов, которые её не называют, например по
исходному коду. Без файла проверяется только политика. Ниже показаны запросы,
которые команда отправляет.

## Отправка результатов

Импортируйте SARIF 2.1.0 (его пишет большинство сканеров), отчёты Nuclei
или ZAP, JSON или CSV в находки рабочего пространства:

```bash
curl -fsS -X POST "$PHANTOM/api/v1/findings/import" \
  -H "Authorization: Bearer $PHANTOM_TOKEN" -H 'Content-Type: application/json' \
  --data "$(jq -n --rawfile c results.sarif '{format: "sarif", content: $c, dry_run: true}')"
```

С `dry_run: true` (по умолчанию) Phantom только показывает, что он
запишет: новые находки, дубликаты и строки, отклонённые потому, что они
вне области рабочего пространства. Утвердите их тем же запросом с `dry_run: false`
— вручную или на защищённом шаге конвейера. Результаты для хостов вне
области рабочего пространства отклоняются всегда, а цели никогда не создаются.

## Можно ли выпускать сборку

```bash
curl -fsS "$PHANTOM/api/v1/findings/gate?fail_on=high&fail_on_overdue=true" \
  -H "Authorization: Bearer $PHANTOM_TOKEN" | tee gate.json | jq -e .passed
```

Проверка не проходит, когда:

- находка **открыта повторно**: она была устранена, а повторная проверка
  показывает, что она вернулась (регрессия);
- находка открыта с серьёзностью `fail_on` или выше (`critical`, `high`,
  `medium`, `low`), если параметр задан;
- открытая находка указывает CVE, которую уже эксплуатируют, если
  `fail_on_exploited=true`;
- находка просрочена, если `fail_on_overdue=true`.

Она никогда не проваливается из-за предполагаемых, дублирующих, ложных,
«won't fix» и устранённых находок, а также находок с принятым риском.
Ответ перечисляет причины и находки за ними:

```json
{
  "passed": false,
  "reasons": ["1 finding(s) reopened"],
  "reopened": [{"id": 41, "title": "Open redirect", "severity": "medium", "status": "reopened"}],
  "blocking": [],
  "exploited": [],
  "overdue": 0
}
```

## GitHub Actions

```yaml
- name: Phantom gate
  env:
    PHANTOM: https://phantom.example.com
    PHANTOM_TOKEN: ${{ secrets.PHANTOM_TOKEN }}
  run: python phantom_ci.py results.sarif --target app.example.com --save --fail-on high
```

Храните токен как секрет репозитория. Чтобы получать уведомления об
изменениях, а не спрашивать, используйте [вебхуки](./webhooks.md).
