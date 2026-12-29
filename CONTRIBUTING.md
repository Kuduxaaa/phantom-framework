# Contributing to Phantom Framework

Thank you for helping. Bug reports, fixes, documentation, signatures and
testing on other platforms are all welcome. This page covers what you need
to know before you open a pull request.

## 1. License

Phantom Framework is released under the [MIT License](LICENSE), and
contributions are accepted under the same license. You keep the copyright
in your work. There is nothing to sign.

### Material that isn't yours

- Don't paste code, payloads, regexes, wordlists or text from other
  projects without saying so. If you adapt something, name its source,
  author, license and commit in the pull request and in the file.
  It keeps its original license and is listed in
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Never adapt material whose license forbids commercial use (for example
  HackTricks content), disclosed bug reports, or anything from a client
  engagement or private bug bounty program.
- If a substantial part of your change was generated with an AI tool,
  say so in the pull request description, and review it as carefully as
  your own code.

### Signatures and skills

- Put your handle in a signature's `author:` field. Add `reference`
  links for the techniques it uses, and credit published payloads to
  their authors.
- Signatures must be safe to run against authorized targets: no
  destructive payloads, no denial of service.
- Future skills will carry provenance fields (`upstream_repo`,
  `upstream_commit`, `upstream_path`, `upstream_license`,
  `copyright_holders`, `changes`); see THIRD_PARTY_NOTICES §10.

## 2. Before you start

- For anything larger than a small fix, open an issue first so the
  approach can be agreed. The issue forms (bug report, feature request)
  ask for what a maintainer needs; the pull request template carries the
  checklist of section 6.
- Security problems in Phantom itself: don't open a public issue. Email
  imkuduxaaa@gmail.com with the details.
- Never include real target data, credentials, tokens or captured client
  traffic in issues, fixtures or tests. Use synthetic values.

## 3. Setting up

```bash
pip install -r backend/requirements-dev.txt
cd frontend && npm install
```

`python run.py` from the repository root applies migrations and starts the
API on port 8000 and the interface on port 5173. See
[Getting started](docs/getting-started.md).

## 4. Code style

The layers must not leak: routers → services → repositories → models.
Engines don't touch the database. Validate input at the API boundary,
enforce scope on the server, bind to loopback by default, and never log
secrets.

**Python (backend)**

- Single quotes, type hints everywhere, async SQLAlchemy 2.x, Pydantic v2
  schemas in `app/schemas` (one module per resource).
- No inline comments. Explain with docstrings on modules, classes and
  functions: `"""` on its own line, a summary, then `Args:`, `Returns:`
  and `Raises:` sections.
- Generous vertical spacing: a blank line after docstrings and guard
  blocks, around `with`/`for`/`try` blocks, and before `return`.
- Align values in multi-line dict literals, type annotations in
  multi-line signatures, and `=` in multi-line keyword-argument calls.
- Domain errors are `app.core.exceptions` types, mapped to HTTP in one
  place, not in services.

**TypeScript and Vue (frontend)**

- Vue 3 `<script setup lang="ts">`, Pinia setup stores, strict TypeScript.
- API access only through `src/api/*`; realtime only through
  `src/api/realtime.ts`. Components never call `fetch` directly.
- Components are atoms, molecules and organisms; views compose organisms.
- Every visual value comes from `src/styles/tokens.css`. No hardcoded
  colors. [Interface](docs/design/interface.md) says which to use when.
- JSDoc blocks instead of inline comments. Prettier config is in the repo
  (no semicolons, single quotes).

**Files and docs**

- Keep files short and split by concern, with an index file where a
  module has several parts. The same goes for documentation pages.
- Update the documentation and the [status page](docs/roadmap/status.md)
  in the same pull request as the behaviour they describe.

## 5. Tests

Run what CI runs before you push:

```bash
cd backend && python -m pytest -q
cd backend && python -m scripts.parity --check
cd backend && python -m scripts.api_types --check
cd backend && python -m alembic upgrade head && python -m alembic check
```

A change to a response schema needs `python -m scripts.api_types` (it
rewrites `frontend/src/api/generated/schema.ts`); the interface's own
types are checked against it in `frontend/src/api/contract.ts`, so the
type check fails when they drift apart.

```bash
cd frontend && npm run type-check && npm test && npm run build-only
```

```bash
cd docs && npm ci && npm run docs:build
```

Backend tests use pytest with an httpx `AsyncClient` against SQLite.
Frontend unit tests use Vitest (`src/**/__tests__`). New behaviour needs
tests; bug fixes need a test that fails without the fix. Model changes
need an Alembic migration.

## 6. Pull requests

- One topic per pull request, with a clear description of what changed
  and why.
- Commit messages follow `type(scope): summary`, for example
  `fix(proxy): keep Host header on replay`.
- Keep the change focused: no unrelated reformatting.
- CI (tests, migrations, build, docs) must pass.
