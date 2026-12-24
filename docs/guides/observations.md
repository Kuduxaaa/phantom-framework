# Observations

What your recorded requests already show, without sending anything. Open
**Findings**; observations stand below the findings, grouped by host and
kind. Record the ones that matter: each becomes a finding with the
requests behind it.

| Observation | Severity | CWE |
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

What is common and harmless on its own, such as a missing header with no
page behind it, is left out.

## Tokens

JSON Web Tokens in a request can be checked offline: their algorithm and
dates, and whether they are signed with a well-known secret. Token values
and the secret stay masked, and nothing leaves your machine.

## REST and MCP

| Route | MCP | Does |
|---|---|---|
| `GET /api/v1/vaults/{id}/observations` | `observation_list` | What the newest requests show |
| `POST /api/v1/vaults/{id}/observations/finding` | `observation_record` | Record one as a finding |
| `POST /api/v1/vaults/{id}/observations/tokens` | `jwt_check` | Check the tokens of a request |
