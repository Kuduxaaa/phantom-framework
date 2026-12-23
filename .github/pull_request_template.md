## What changed and why

<!-- One topic per pull request. Link the issue it closes. -->

## How it was tested

<!-- Tests added or changed, and what you checked by hand. -->

## Checklist

- [ ] Commit messages follow `type(scope): summary`.
- [ ] Tests cover the change; backend `pytest` and frontend `vitest` pass.
- [ ] A model change has an Alembic migration that upgrades and downgrades.
- [ ] The capability manifest is current (`python -m scripts.parity --check`) and so are the API types (`python -m scripts.api_types --check`).
- [ ] User-facing behaviour is documented (English and Russian guides).
- [ ] No real target data, credentials, tokens or captured client traffic in code, fixtures or tests.
- [ ] I can contribute this change under the MIT License (LICENSE).
