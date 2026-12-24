# Out-of-band callbacks

Some vulnerabilities never show in the answer. A server with a blind SSRF
fetches the URL you gave it but returns nothing about it; an XML parser
with external entities, or a command injected into a background job,
behaves the same. The proof is that the target calls somewhere else. For
that, Phantom hands out callback URLs on its own public address and
records every HTTP request that reaches one.

## Turn it on

Targets must be able to reach Phantom, so **Proxy › Callbacks** first asks
for the address they can use:

- **Only targets on this machine** uses Phantom's own local address, for
  practice applications and services that run beside it.
- For anything else, give a public address that forwards to your
  workstation: a tunnel, or a small relay you control, for example
  `https://callbacks.example.com`.

The address is used at once and kept; **Change address** replaces or
removes it. `PHANTOM_OOB_URL` sets the address Phantom starts with when
none is saved.

Callbacks arrive at `{address}/api/v1/oob/{token}`. This path needs no
sign-in: the target's server calls it. Without an address, scans skip
signatures that need a callback (the scan log names them).

## In scans

A signature that contains `{{interactsh-url}}` gets one callback URL for
its run, without the scheme, as Nuclei templates expect
(`http://{{interactsh-url}}`). After its requests, Phantom waits up to
five seconds for a callback, then matches the `interactsh_protocol` part
(`http`) and the `interactsh_request` part (the requests that arrived,
as text). The finding records where the callbacks came from.

The built-in **Blind Server-Side Request Forgery (out-of-band)** signature
(`blind-ssrf-oob`) uses this: it puts the URL in every parameter found on
the target and in common URL-taking ones. Each request carries its own
number in the URL, so the finding names the address and parameter that
made the server call back.

## By hand

**Proxy › Callbacks** makes a URL on demand (with an optional label) and copies
it. Put it anywhere a request can carry it: a parameter, a header, a JSON
field, an XML entity. Choose a URL to see the requests that reached it,
newest last, with method, path and query, headers, body and the source
address; the list refreshes every few seconds. Right-click a URL (or use
⋯) to show its requests, copy it, or forget it (Del).

## Limits

- Only HTTP callbacks are recorded. DNS-only callbacks (a name that is
  resolved but never fetched) need a DNS zone delegated to Phantom, which
  is not built.
- Callbacks are kept in memory for three hours and are gone after a
  restart: at most 5,000 URLs, 50 requests each, and the first 8 KiB of
  each body.
- Requests to URLs Phantom did not hand out are answered the same way and
  not kept, so the public path cannot be used to fill the store or to
  learn which URLs exist.
- The address, the list of URLs and forgetting them are yours only.

## Agents

| Tool | Permission | Does |
| --- | --- | --- |
| `callback_create` | testing: create | A new URL to put in a request |
| `callback_get` | testing: read | What reached it, redacted, waiting up to 20 seconds for the first request |

## API

| Method | Path | Does |
| --- | --- | --- |
| `GET` | `/api/v1/oob-status` | Whether callbacks are on, and the address |
| `PUT` | `/api/v1/oob-address` | Set the address (`url`), or remove it with null |
| `POST` | `/api/v1/oob-tokens` | A new URL (`label` optional) |
| `GET` | `/api/v1/oob-tokens` | Open URLs, newest first, with how many requests reached each |
| `GET` | `/api/v1/oob-tokens/{token}` | One URL and every request that reached it |
| `DELETE` | `/api/v1/oob-tokens/{token}` | Forget a URL |
| any | `/api/v1/oob/{token}[/…]` | The public callback endpoint |

Code: `backend/app/core/oob.py` (the store),
`backend/app/api/v1/oob.py`, `backend/app/core/scanners/signature_scanner.py`
(signatures), `frontend/src/components/proxy/oob/`.
