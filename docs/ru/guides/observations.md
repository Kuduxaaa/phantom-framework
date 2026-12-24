# Наблюдения

То, что уже видно в записанных запросах, без отправки новых. Откройте
**Находки**: наблюдения стоят под находками, сгруппированные по хосту и
виду. Запишите важные: каждое станет находкой со своими запросами.

| Наблюдение | Критичность | CWE |
|---|---|---|
| Error details shown to visitors | medium | CWE-209 |
| Directory listing is on | medium | CWE-548 |
| Serialized objects travel through the client | medium | CWE-502 |
| Accepts a token without a signature | high | CWE-347 |
| Session cookie without protection | medium | CWE-1004 |
| Cross-site cookie without Secure | low | CWE-614 |
| Secure page loads code over plain HTTP | medium | CWE-311 |
| Password form over plain HTTP | high | CWE-319 |
| Any site may read answers with credentials | high | CWE-942 |
| Content security policy allows inline code | low | CWE-1021 |
| HTTPS is not enforced for long | low | CWE-319 |
| Internal address in an answer | info | CWE-200 |
| Source code of the front end is public | info | CWE-540 |

Обычное и само по себе безобидное, например отсутствующий заголовок без
страницы за ним, в список не попадает.

## Токены

JSON Web Token из запроса можно проверить без сети: алгоритм, даты и не
подписан ли он общеизвестным секретом. Значения токенов и секрет остаются
скрытыми, и ничего не покидает ваш компьютер.

## REST и MCP

| Маршрут | MCP | Что делает |
|---|---|---|
| `GET /api/v1/vaults/{id}/observations` | `observation_list` | Что видно в последних запросах |
| `POST /api/v1/vaults/{id}/observations/finding` | `observation_record` | Записать наблюдение как находку |
| `POST /api/v1/vaults/{id}/observations/tokens` | `jwt_check` | Проверить токены запроса |
