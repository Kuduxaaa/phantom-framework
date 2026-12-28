# Request collections

A collection keeps requests you send again and again: a login, the API
calls of one feature, a sequence you replay after each deploy. Open
**Collections** from the Proxy tools.

## Definitions, not sends

An item in a collection is a definition: the raw request, where it goes
(scheme, host, port), how it is sent (follow redirects, timeout,
Content-Length) and a note. Nothing is ever sent from a collection.
Opening a definition (Enter, a double click, or **Open in Repeater** in
its menu) creates a new Repeater tab, and the request is sent from
there under the workspace's scope, its engagement rules and the emergency
stop.

To add a definition, open or edit a Repeater tab, then choose
**Save Repeater tab here** in the open collection.

## Organising

- Create a collection by naming it at the top of the list.
- Right-click a collection (or press the menu key) to rename, export or
  delete it; deleting asks in the row first.
- Right-click a request to open, rename, move up or down, copy its raw
  text or remove it. Delete on a focused row asks to remove it.

A workspace holds at most 200 collections, and a collection at most 500
requests.

## Export and import

**Export JSON** writes a `phantom.collection/1` file: the collection's
name, description and its definitions, without ids. **Import JSON…**
always creates a new collection from such a file; it never changes an
existing one. Raw requests are exported as stored, so a collection
holding session cookies exports them too: check before sharing a file.

## Import an OpenAPI or Swagger description

**Import OpenAPI…** turns a JSON or YAML OpenAPI 3 or Swagger 2
description into a new collection: one request definition per
operation, whatever the method. A query or header parameter is an
empty value to fill in; a path parameter stays written as the
description names it (`/users/{userId}`); an operation with a request
body gets a `Content-Type: application/json` header and a `{}`
placeholder. Choosing a file (or dropping one) previews the operations
it found; the base URL comes from the description's first absolute
`servers[].url` (3.x) or its `schemes`, `host` and `basePath` (2.0),
unless given under **Base URL**. Nothing is sent: open a definition to
send it, same as any other.

## Import a GraphQL introspection result

**Import GraphQL…** turns the JSON response of a standard introspection
query (`{"data": {"__schema": ...}}`, or the `__schema` itself) into a
new collection: one request definition per query or mutation root
field, each a `POST` to the endpoint given under **GraphQL endpoint**
(always required: an introspection result never carries its own). A
field whose return type is a plain value needs no selection; one
returning an object gets the smallest selection that reaches a value
inside it, found by walking the schema one field at a time, and a
typed placeholder for every argument it must be given. A field whose
return type never reaches a value this way within a few levels — a
union with no plain answer among its possibilities, or an object nested
too deep — is left out rather than sent as a query that would not
validate; subscriptions are left out entirely, since they run over a
different transport, not a request this can send. Choosing a file (or
dropping one) and an endpoint previews the operations it found. Nothing
is sent: open a definition to send it, same as any other.

## Import a Postman collection

**Import Postman…** turns a v2.x collection export (JSON) into a new
collection: one request definition per request item, folders read
recursively and named by their folder path (`Auth / Login`). A
`{{name}}` anywhere in a url, header or body is replaced from the
collection's own top-level `variable` list when it names one; an
external Postman environment is not read, so a variable it alone would
supply is left as written. Choosing a file (or dropping one) previews
the requests it found; a request whose url is not absolute http(s)
(once substituted) refuses the whole import, so a collection that only
ever worked with an environment's base URL needs that variable added to
the collection itself first. Nothing is sent: open a definition to send
it, same as any other.

## Agents

Agents with `http_evidence.read` list collections and read them with
credentials masked (`collection_list`, `collection_get`); with
`http_evidence.update` they create collections, add definitions and
import an OpenAPI/Swagger description, a Postman collection or a
GraphQL introspection result (`collection_create`, `collection_add`,
`collection_import_openapi`, `collection_import_postman`,
`collection_import_graphql`), recorded with actor "agent". Masked text
is refused, so a definition never stores `••••` in place of a
credential. Renaming, reordering, deleting, export and JSON import stay
with the user.

## REST

| Route | Does |
|---|---|
| `GET /api/v1/collections` | Collections by name, with request counts |
| `POST /api/v1/collections` | Create (`name`, `description`) |
| `GET /api/v1/collections/{cid}` | A collection with its requests in order |
| `PATCH`, `DELETE /api/v1/collections/{cid}` | Rename or describe; delete with its requests |
| `GET /api/v1/collections/{cid}/export` | The `phantom.collection/1` export |
| `POST /api/v1/collections/import` | Create a collection from an export |
| `POST /api/v1/collections/import-openapi` | Create a collection from an OpenAPI or Swagger description (multipart `file`; `dry_run` previews) |
| `POST /api/v1/collections/import-postman` | Create a collection from a Postman collection export (multipart `file`; `dry_run` previews) |
| `POST /api/v1/collections/import-graphql` | Create a collection from a GraphQL introspection result (multipart `file`, required `base_url`; `dry_run` previews) |
| `POST /api/v1/collections/{cid}/items` | Add a definition at the end |
| `PATCH`, `DELETE /api/v1/collections/{cid}/items/{iid}` | Change or move (`position`); remove |
