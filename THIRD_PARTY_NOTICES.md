# Third-Party Notices — Phantom Framework

Phantom Framework includes, depends on, or is distributed with software,
fonts, icons, detection templates and data made by others. **These
components are not covered by Phantom's own MIT License.** Each one is
governed by its own license, listed here.

Inventory date: 2026-11-28. The dependency tables were regenerated on that
date from `frontend/package-lock.json`, `docs/package-lock.json` and the
installed backend environment, and match the state of the repository after
commit `c1138dd`. Regenerate them at every release.

## Contents

1. How to read this file
2. Fonts (SIL Open Font License 1.1)
3. Icons (ISC, MIT)
4. Material with separate provenance (shadcn-vue, Nuclei, FuzzDB, MIT detection templates, CVSS v4.0 calculator)
5. Backend (Python) packages
6. Frontend (npm) packages
7. Documentation site
8. Apache-2.0 NOTICE contents
9. License texts
10. Reserved: Skills Engine adapted material (MIT / CC BY 4.0)

---

## 1. How to read this file

- **Bundled** means the component's files are inside something Phantom
  distributes (the repository, the built web UI in `frontend/dist`, the
  docs site, a container image). Bundled components need their notice and
  license text to go with them.
- **Installed** means the component is downloaded by the user's package
  manager from its own source (for example `pip install -r
  requirements.txt`). Phantom does not redistribute it, but it is listed so
  users know what they get.
- "Author / holder" is taken from package metadata. Where metadata does not
  name a holder, see that package's own `LICENSE` file, which is the
  authoritative notice.
- Short license texts are in §9; long ones are linked there.

---

## 2. Fonts — SIL Open Font License 1.1

Bundled in the web UI (through Fontsource, as WOFF2 files in
`frontend/dist/assets/`) and in the docs site (`docs/public/fonts/`). The
fonts are unmodified, keep their original names and are not sold by
themselves. The full OFL text for each family ships with them:

- Web UI: `frontend/public/licenses/OFL-*.txt` and
  `frontend/public/licenses/NOTICE.txt` (served as `/licenses/` in the
  built interface).
- Docs site: `docs/public/fonts/OFL-*.txt` and `docs/public/fonts/NOTICE`.

| Font | Package | Copyright | Upstream |
|---|---|---|---|
| Geist | `@fontsource/geist` 5.3.1 (web UI and docs site) | Copyright 2024 The Geist Project Authors | https://github.com/vercel/geist-font |
| Geist Mono | `@fontsource/geist-mono` 5.3.1 (web UI and docs site) | Copyright 2024 The Geist Project Authors | https://github.com/vercel/geist-font |

Fontsource packaging: https://github.com/fontsource/font-files (packaging
under MIT; font files under OFL-1.1). Official OFL text:
https://openfontlicense.org/open-font-license-official-text/

---

## 3. Icons

### 3.1 Lucide (via `@lucide/vue` 1.81.0)

ISC License. Copyright (c) 2026 Lucide Icons and Contributors.
https://github.com/lucide-icons/lucide

Some Lucide icons are derived from Feather:
MIT License. Copyright (c) 2013-present Cole Bemis.
https://github.com/feathericons/feather

The package's complete `LICENSE` (ISC text, the list of Feather-derived
icons and the Feather MIT text) ships with the built interface as
`frontend/public/licenses/LICENSE-Lucide.txt`.

### 3.2 Phantom icon set (`frontend/src/components/icons/icon-paths.ts`)

Several path definitions in this file follow Lucide and Feather geometry
(for example `sun`, `moon`, `close`, `arrow-right`, `command`, `settings`,
`upload`, `download`, `eye`, `search`, `external`). Those paths are
provided under the Lucide ISC License and, where Lucide derives them from
Feather, the Feather MIT License, with the notices in §3.1. The file's
header carries the same attribution. Icons that Phantom drew itself (such
as `vault`, `proxy`, `payload`, `decoder`, `graph`) are part of Phantom
Framework under its MIT License.

---

## 4. Material with separate provenance

### 4.1 shadcn-vue generated components

`frontend/src/components/ui/{context-menu,dropdown-menu,popover,skeleton,tooltip}`
were generated with the shadcn-vue CLI (`frontend/components.json`, style
`new-york`) and then adapted. The generated code remains under the MIT
License; Phantom's adaptations are part of Phantom Framework.
MIT License. Copyright (c) 2023 unovue (shadcn-vue, a Vue port of shadcn/ui).
https://github.com/unovue/shadcn-vue (text in §9.1).

### 4.2 Nuclei and Jaeles

Phantom's signature format was inspired by ProjectDiscovery's Nuclei
(MIT). No Nuclei code is included.
https://github.com/projectdiscovery/nuclei

The signatures in `backend/templates/community/` are converted from
`nuclei-templates` (https://github.com/projectdiscovery/nuclei-templates,
MIT License, Copyright (c) 2025 ProjectDiscovery, Inc.) and
`jaeles-signatures` (https://github.com/jaeles-project/jaeles-signatures,
MIT License, by @j3ssiejjj and contributors). `imported-from` in each file
says which; `backend/templates/community/LICENSE` has the notice.

### 4.3 FuzzDB

`backend/templates/exposure/errors-and-vulns.yaml` states that its error
patterns are based on FuzzDB `regex/errors.txt`.
https://github.com/fuzzdb-project/fuzzdb

FuzzDB is Copyright (c) 2010-2019, Adam Muntner, and is licensed under a
BSD-style 3-clause license (text in §9.3, with "fuzzdb" as the project
name in clause 3) and under Creative Commons Attribution 3.0
(http://creativecommons.org/licenses/by/3.0/legalcode).

### 4.5 CVSS v4.0 calculator data and scoring method

`backend/app/core/findings/cvss4.py`, `backend/app/core/findings/cvss4_table.py`,
`frontend/src/utils/cvss4.ts` and `frontend/src/utils/cvss4Table.ts` port
the scoring method and contain the macro-vector table, maximal vectors
and severity depths of FIRST's CVSS v4.0 reference calculator
(`cvss_lookup.js`, `max_composed.js`, `max_severity.js`, `cvss_score.js`).
https://github.com/FIRSTdotorg/cvss-v4-calculator

Copyright FIRST, Red Hat, and contributors. BSD 2-Clause License (text
in §9.4).

### 4.6 Botonomus (browser driver)

`backend/app/core/browser/driver/` is adapted from Botonomus 0.4.1
(`botonomus.cdp`). MIT License. Copyright (c) 2026 Botonomus contributors
(text in §9.1).

### 4.4 Detection templates by other authors (MIT License)

These ten files in `backend/templates/` name authors other than Phantom.
They were published in this repository under the MIT License and **remain
under the MIT License** in every version.
`backend/templates/LICENSE` repeats this list with the license text; the
other templates in that directory are part of Phantom Framework under its MIT
License.

| File | Author(s) named in the file |
|---|---|
| `exposure/errors-and-vulns.yaml` | GochaOqradze (patterns based on FuzzDB, §4.3) |
| `exposure/credentials-disclosure.yaml` | Sy3Omda |
| `injection/command/os-command.yaml` | GochaOqradze |
| `injection/crlf/crlf.yaml` | GochaOqradze |
| `injection/template/ssti.yaml` | GochaOqradze |
| `injection/xss/dom-based.yaml` | GochaOqradze |
| `injection/xss/polyglot.yaml` | GochaOqradze; the XSS polyglot payload is credited to Brute Logic (Rodolfo Assis) |
| `misconfiguration/403-bypass-header.yaml` | GochaOqradze |
| `misconfiguration/403-bypass-path.yaml` | GochaOqradze |
| `ssrf/ssrf.yaml` | GochaOqradze |

```
MIT License

Copyright (c) 2026 the authors named in the `author:` field of each file
listed above

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 5. Backend (Python) packages

**Installed** from PyPI by `pip install -r backend/requirements.txt`
(`requirements-dev.txt` for the dev-only set). Bundled only when Phantom
ships a backend container image or installer. Versions were resolved from
the development environment (Python 3.14.4) on 2026-11-28; the backend has
no lock file, so users may receive newer versions. `(direct)` marks
packages named in `requirements*.txt`. Not installed in that environment:
`httpx2-jsfetch` (declared by `mcp`, platform-specific), and `pywin32`
(PSF-2.0, Windows only, declared by `mcp`). `aiohttp` vendors `llhttp` (MIT).

#### Backend runtime (prod)

| Package | Version | License (SPDX) | Copyright holder / author (from metadata) | Source |
|---|---|---|---|---|
| aiohappyeyeballs | 2.7.1 | PSF-2.0 | J. Nick Koston | https://github.com/aio-libs/aiohappyeyeballs |
| aiohttp (direct) | 3.14.5 | Apache-2.0 AND MIT | (see project LICENSE) | https://github.com/aio-libs/aiohttp |
| aiosignal | 1.4.0 | Apache-2.0 | (see project LICENSE) | https://github.com/aio-libs/aiosignal |
| aiosqlite (direct) | 0.22.1 | MIT | Amethyst Reese | https://github.com/omnilib/aiosqlite |
| alembic (direct) | 1.20.1 | MIT | Mike Bayer | https://alembic.sqlalchemy.org |
| annotated-doc | 0.0.7 | MIT | Sebastián Ramírez | https://github.com/fastapi/annotated-doc |
| annotated-types | 0.8.0 | MIT | Adrian Garcia Badaracco| https://github.com/annotated-types/annotated-types |
| anyio | 4.16.0 | MIT | Alex Grönholm | https://github.com/agronholm/anyio |
| asyncpg (direct) | 0.32.0 | Apache-2.0 | MagicStack Inc | https://github.com/MagicStack/asyncpg |
| attrs | 26.1.0 | MIT | Hynek Schlawack | https://github.com/python-attrs/attrs |
| brotli (direct) | 1.2.1 | MIT | The Brotli Authors | https://github.com/google/brotli |
| certifi | 2026.11.20 | MPL-2.0 | Kenneth Reitz | https://github.com/certifi/python-certifi |
| cffi | 2.1.1 | MIT-0 | Armin Rigo, Maciej Fijalkowski | https://github.com/python-cffi/cffi |
| charset-normalizer | 3.5.3 | MIT | Ahmed TAHRI | https://github.com/jawah/charset_normalizer |
| click | 8.5.1 | BSD-3-Clause | (see project LICENSE) | https://github.com/pallets/click/ |
| cryptography (direct) | 50.0.2 | Apache-2.0 OR BSD-3-Clause | The Python Cryptographic Authority and individual contributors | https://github.com/pyca/cryptography |
| docker (direct) | 7.2.0 | Apache-2.0 | Docker Inc. | https://github.com/docker/docker-py |
| fastapi (direct) | 0.165.0 | MIT | Sebastián Ramírez | https://github.com/fastapi/fastapi |
| frozenlist | 1.8.0 | Apache-2.0 | (see project LICENSE) | https://github.com/aio-libs/frozenlist |
| greenlet | 3.5.6 | MIT AND PSF-2.0 | Alexey Borzenkov | https://greenlet.readthedocs.io |
| h11 | 0.16.0 | MIT | Nathaniel J. Smith | https://github.com/python-hyper/h11 |
| httpcore | 1.0.9 | BSD-3-Clause | Tom Christie | https://www.encode.io/httpcore/ |
| httpcore2 | 2.16.2 | BSD-3-Clause | Tom Christie | https://github.com/pydantic/httpx2 |
| httptools | 0.9.0 | MIT | Yury Selivanov | https://github.com/MagicStack/httptools |
| httpx (direct) | 0.29.0 | BSD-3-Clause | Tom Christie | https://github.com/encode/httpx |
| httpx2 | 2.16.2 | BSD-3-Clause | Tom Christie | https://github.com/pydantic/httpx2 |
| idna | 3.20 | BSD-3-Clause | Kim Davies | https://github.com/kjd/idna |
| jsonschema | 4.26.0 | MIT | Julian Berman | https://github.com/python-jsonschema/jsonschema |
| jsonschema-specifications | 2025.9.1 | MIT | Julian Berman| https://github.com/python-jsonschema/jsonschema-specifications |
| lxml (direct) | 6.1.3 | BSD-3-Clause | lxml dev team | https://lxml.de/ |
| Mako | 1.4.3 | MIT | Mike Bayer | https://www.makotemplates.org/ |
| MarkupSafe | 3.0.4 | BSD-3-Clause | (see project LICENSE) | https://github.com/pallets/markupsafe/ |
| mcp (direct) | 2.3.0 | MIT | Model Context Protocol a Series of LF Projects, LLC. | https://modelcontextprotocol.io |
| mcp-types | 2.3.0 | MIT | Model Context Protocol a Series of LF Projects, LLC. | https://modelcontextprotocol.io |
| multidict (direct) | 7.2.1 | Apache-2.0 | Andrew Svetlov | https://github.com/aio-libs/multidict |
| opentelemetry-api | 1.45.2 | Apache-2.0 | OpenTelemetry Authors| https://github.com/open-telemetry/opentelemetry-python/tree/main/opentelemetry-api |
| propcache | 0.5.4 | Apache-2.0 | Andrew Svetlov | https://github.com/aio-libs/propcache |
| pycparser | 3.12 | BSD-3-Clause | Eli Bendersky | https://github.com/eliben/pycparser |
| pydantic (direct) | 2.14.4 | MIT | Samuel Colvin, Eric Jolibois| https://github.com/pydantic/pydantic |
| pydantic-settings (direct) | 2.16.3 | MIT | Samuel Colvin, Eric Jolibois| https://github.com/pydantic/pydantic-settings |
| pydantic_core | 2.50.5 | MIT | Samuel Colvin, Adrian Garcia Badaracco| https://github.com/pydantic/pydantic |
| PyJWT | 2.15.1 | MIT | Jose Padilla | https://github.com/jpadilla/pyjwt |
| python-dotenv (direct) | 1.2.4 | BSD-3-Clause | Saurabh Kumar | https://github.com/theskumar/python-dotenv |
| python-multipart (direct) | 0.0.34 | Apache-2.0 | Andrew Dunham | https://github.com/Kludex/python-multipart |
| PyYAML (direct) | 6.0.4 | MIT | Kirill Simonov | https://pyyaml.org/ |
| referencing | 0.37.0 | MIT | Julian Berman | https://github.com/python-jsonschema/referencing |
| regex (direct) | 2026.11.25 | Apache-2.0 AND CNRI-Python | Matthew Barnett | https://github.com/mrabarnett/mrab-regex |
| requests | 2.34.2 | Apache-2.0 | Kenneth Reitz | https://github.com/psf/requests |
| rpds-py | 2026.9.1 | MIT | Julian Berman | https://github.com/crate-py/rpds |
| SQLAlchemy (direct) | 2.1.9 | MIT | Mike Bayer | https://www.sqlalchemy.org |
| sniffio (direct) | 1.3.1 | MIT OR Apache-2.0 | Nathaniel J. Smith | https://github.com/python-trio/sniffio |
| sse-starlette | 3.7.1 | BSD-3-Clause | sysid | https://github.com/sysid/sse-starlette |
| starlette | 1.10.0 | BSD-3-Clause | Tom Christie | https://github.com/Kludex/starlette |
| truststore | 0.10.5 | MIT | Seth Michael Larson, David Gli | https://github.com/sethmlarson/truststore |
| typing-inspection | 0.4.5 | MIT | Victorien Plot | https://github.com/pydantic/typing-inspection |
| tzdata (direct) | 2026.6 | Apache-2.0 | Python Software Foundation | https://github.com/python/tzdata |
| typing_extensions | 4.16.0 | PSF-2.0 | Guido van Rossum, Jukka Lehtosalo, Łukasz Langa, Michael Lee and others | https://github.com/python/typing_extensions |
| urllib3 | 2.8.1 | MIT | Andrey Petrov | https://github.com/urllib3/urllib3 |
| uvicorn (direct) | 0.54.0 | BSD-3-Clause | Tom Christie | https://uvicorn.dev/ |
| uvloop | 0.23.0 | MIT OR Apache-2.0 | Yury Selivanov | https://github.com/MagicStack/uvloop |
| watchfiles | 1.3.0 | MIT | Samuel Colvin | https://github.com/samuelcolvin/watchfiles |
| websockets | 13.1 | BSD-3-Clause | Aymeric Augustin | https://github.com/python-websockets/websockets |
| yarl | 1.25.1 | Apache-2.0 | Andrew Svetlov | https://github.com/aio-libs/yarl |
| zstandard (direct) | 0.25.0 | BSD-3-Clause | Gregory Szorc | https://github.com/indygreg/python-zstandard |

#### Backend development / test only (dev)

| Package | Version | License (SPDX) | Copyright holder / author (from metadata) | Source |
|---|---|---|---|---|
| iniconfig | 2.3.1 | MIT | Ronny Pfannschmidt, Holger | https://github.com/pytest-dev/iniconfig |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | Donald Stufft | https://github.com/pypa/packaging |
| pluggy | 1.7.0 | MIT | Holger Krekel | https://github.com/pytest-dev/pluggy |
| Pygments | 2.21.0 | BSD-2-Clause | Georg Brandl | https://pygments.org |
| pytest (direct) | 9.2.0 | MIT | Brianna Laugher, Bruno Oliveira, Floris Bruynooghe and others | https://docs.pytest.org/en/latest/ |
| pytest-asyncio (direct) | 1.5.0 | Apache-2.0 | Tin Tvrtković | https://github.com/pytest-dev/pytest-asyncio |

## 6. Frontend (npm) packages

The runtime list is the full production dependency tree from
`frontend/package-lock.json` and is **conservative**: some entries (for
example `unplugin`, `chokidar`, `@babel/*`, `@vue/compiler-*`, pulled in by
vue-router's build plugin) run only at build time and are not in the
browser bundle. The font and icon license texts that must travel with the
built interface are shipped in `frontend/public/licenses/` (copied to
`dist/licenses/` by the build). The build toolchain list is not shipped;
it is listed for completeness. `devDependencies` (132
packages: TypeScript, Vite, Vitest, Prettier, vue-tsc and their trees) are
not shipped and are not listed; they include `caniuse-lite` (CC-BY-4.0)
and `memorystream` (MIT per its LICENSE file).

#### Frontend runtime (conservative production tree) — 174 packages

| Package | Version | License | Author / holder | Source |
|---|---|---|---|---|
| @babel/helper-string-parser | 7.29.15 | MIT | The Babel Team | https://github.com/babel/babel |
| @babel/helper-string-parser | 8.1.3 | MIT | The Babel Team | https://github.com/babel/babel |
| @babel/helper-validator-identifier | 7.29.7 | MIT | The Babel Team | https://github.com/babel/babel |
| @babel/helper-validator-identifier | 8.0.6 | MIT | The Babel Team | https://github.com/babel/babel |
| @babel/parser | 7.29.15 | MIT | The Babel Team | https://github.com/babel/babel |
| @babel/parser | 8.1.3 | MIT | The Babel Team | https://github.com/babel/babel |
| @babel/types | 7.29.15 | MIT | The Babel Team | https://github.com/babel/babel |
| @babel/types | 8.1.3 | MIT | The Babel Team | https://github.com/babel/babel |
| @codemirror/autocomplete | 6.20.4 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/autocomplete |
| @codemirror/commands | 6.11.2 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/commands |
| @codemirror/lang-angular | 0.1.4 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-angular |
| @codemirror/lang-cpp | 6.0.3 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-cpp |
| @codemirror/lang-css | 6.3.1 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-css |
| @codemirror/lang-go | 6.0.1 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-go |
| @codemirror/lang-html | 6.4.12 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/lang-html |
| @codemirror/lang-java | 6.0.2 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-java |
| @codemirror/lang-javascript | 6.2.5 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-javascript |
| @codemirror/lang-jinja | 6.0.1 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/lang-jinja |
| @codemirror/lang-json | 6.0.2 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-json |
| @codemirror/lang-less | 6.0.2 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-less |
| @codemirror/lang-liquid | 6.3.4 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/lang-liquid |
| @codemirror/lang-markdown | 6.5.2 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/lang-markdown |
| @codemirror/lang-php | 6.0.2 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-php |
| @codemirror/lang-python | 6.2.1 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-python |
| @codemirror/lang-rust | 6.0.2 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-rust |
| @codemirror/lang-sass | 6.0.2 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-sass |
| @codemirror/lang-sql | 6.10.0 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-sql |
| @codemirror/lang-vue | 0.1.3 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-vue |
| @codemirror/lang-wast | 6.0.2 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-wast |
| @codemirror/lang-xml | 6.1.0 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-xml |
| @codemirror/lang-yaml | 6.1.3 | MIT | Marijn Haverbeke | https://github.com/codemirror/lang-yaml |
| @codemirror/language | 6.13.1 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/language |
| @codemirror/language-data | 6.5.2 | MIT | Marijn Haverbeke | https://github.com/codemirror/language-data |
| @codemirror/legacy-modes | 6.5.5 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/legacy-modes |
| @codemirror/lint | 6.9.8 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/lint |
| @codemirror/state | 6.7.6 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/state |
| @codemirror/streamparser | 6.0.0 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/streamparser |
| @codemirror/view | 6.44.2 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/codemirror/view |
| @floating-ui/core | 1.8.0 | MIT | atomiks | https://github.com/floating-ui/floating-ui |
| @floating-ui/dom | 1.8.0 | MIT | atomiks | https://github.com/floating-ui/floating-ui |
| @floating-ui/utils | 0.2.12 | MIT | atomiks | https://github.com/floating-ui/floating-ui |
| @floating-ui/vue | 2.0.1 | MIT | lozinsky | https://github.com/floating-ui/floating-ui |
| @fontsource/geist | 5.3.1 | OFL-1.1 | Google Inc. | https://github.com/fontsource/font-files |
| @fontsource/geist-mono | 5.3.1 | OFL-1.1 | Google Inc. | https://github.com/fontsource/font-files |
| @internationalized/date | 3.12.4 | Apache-2.0 | (see package LICENSE) | https://github.com/adobe/react-spectrum/tree/main/packages/@internationalized/date |
| @internationalized/number | 3.6.9 | Apache-2.0 | (see package LICENSE) | https://github.com/adobe/react-spectrum |
| @jridgewell/gen-mapping | 0.3.13 | MIT | Justin Ridgewell | https://github.com/jridgewell/sourcemaps |
| @jridgewell/remapping | 2.3.5 | MIT | Justin Ridgewell | https://github.com/jridgewell/sourcemaps |
| @jridgewell/resolve-uri | 3.1.3 | MIT | Justin Ridgewell | https://github.com/jridgewell/resolve-uri |
| @jridgewell/sourcemap-codec | 1.6.0 | MIT | Justin Ridgewell | https://github.com/jridgewell/sourcemaps |
| @jridgewell/trace-mapping | 0.3.31 | MIT | Justin Ridgewell | https://github.com/jridgewell/sourcemaps |
| @lezer/common | 1.5.7 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/common |
| @lezer/cpp | 1.1.6 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/cpp |
| @lezer/css | 1.3.9 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/css |
| @lezer/go | 1.0.1 | MIT | Marijn Haverbeke | https://github.com/lezer-parser/go |
| @lezer/highlight | 1.2.5 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/highlight |
| @lezer/html | 1.3.13 | MIT | Marijn Haverbeke | https://github.com/lezer-parser/html |
| @lezer/java | 1.2.1 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/java |
| @lezer/javascript | 1.5.7 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/javascript |
| @lezer/json | 1.0.3 | MIT | Arun Srinivasan | https://github.com/lezer-parser/json |
| @lezer/lr | 1.4.13 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/lr |
| @lezer/markdown | 1.8.2 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/markdown |
| @lezer/php | 1.0.6 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/php |
| @lezer/python | 1.1.20 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/python |
| @lezer/rust | 1.0.3 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/lezer/rust |
| @lezer/sass | 1.1.0 | MIT | Marijn Haverbeke | https://github.com/lezer-parser/sass |
| @lezer/xml | 1.0.6 | MIT | Marijn Haverbeke | https://github.com/lezer-parser/xml |
| @lezer/yaml | 1.0.4 | MIT | Marijn Haverbeke | https://github.com/lezer-parser/yaml |
| @lucide/vue | 1.81.0 | ISC | Eric Fennis | https://github.com/lucide-icons/lucide |
| @marijn/find-cluster-break | 1.0.4 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/marijn/find-cluster-break |
| @rolldown/pluginutils | 1.1.1 | MIT | (see package LICENSE) | https://github.com/rolldown/plugins |
| @swc/helpers | 0.5.24 | Apache-2.0 | 강동윤 | https://github.com/swc-project/swc |
| @tanstack/table-core | 8.21.3 | MIT | Tanner Linsley | https://github.com/TanStack/table |
| @tanstack/virtual-core | 3.19.13 | MIT | Tanner Linsley | https://github.com/TanStack/virtual |
| @tanstack/vue-table | 8.21.3 | MIT | Tanner Linsley | https://github.com/TanStack/table |
| @tanstack/vue-virtual | 3.13.54 | MIT | Tanner Linsley | https://github.com/TanStack/virtual |
| @types/estree | 1.0.11 | MIT | (see package LICENSE) | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/web-bluetooth | 0.0.22 | MIT | (see package LICENSE) | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/web-bluetooth | 0.0.21 | MIT | (see package LICENSE) | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @vue-macros/common | 3.1.4 | MIT | Kevin Deng | https://github.com/vue-macros/vue-macros |
| @vue/compiler-core | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vue/compiler-dom | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vue/compiler-sfc | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vue/compiler-ssr | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vue/devtools-api | 7.7.10 | MIT | webfansplz | https://github.com/vuejs/devtools |
| @vue/devtools-api | 8.2.1 | MIT | webfansplz | https://github.com/vuejs/devtools |
| @vue/devtools-kit | 7.7.10 | MIT | webfansplz | https://github.com/vuejs/devtools |
| @vue/devtools-kit | 8.2.1 | MIT | webfansplz | https://github.com/vuejs/devtools |
| @vue/devtools-shared | 7.7.10 | MIT | webfansplz | https://github.com/vuejs/devtools |
| @vue/devtools-shared | 8.2.1 | MIT | webfansplz | https://github.com/vuejs/devtools |
| @vue/reactivity | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vue/runtime-core | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vue/runtime-dom | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vue/server-renderer | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vue/shared | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| @vueuse/core | 15.1.0 | MIT | Anthony Fu | https://github.com/vueuse/vueuse |
| @vueuse/core | 14.4.0 | MIT | Anthony Fu | https://github.com/vueuse/vueuse |
| @vueuse/metadata | 15.1.0 | MIT | Anthony Fu | https://github.com/vueuse/vueuse |
| @vueuse/metadata | 14.4.0 | MIT | Anthony Fu | https://github.com/vueuse/vueuse |
| @vueuse/shared | 15.1.0 | MIT | Anthony Fu | https://github.com/vueuse/vueuse |
| @vueuse/shared | 14.4.0 | MIT | Anthony Fu | https://github.com/vueuse/vueuse |
| acorn | 8.19.0 | MIT | (see package LICENSE) | https://github.com/acornjs/acorn |
| aria-hidden | 1.2.6 | MIT | Anton Korzunov | https://github.com/theKashey/aria-hidden |
| ast-kit | 2.2.0 | MIT | Kevin Deng | https://github.com/sxzz/ast-kit |
| ast-kit | 3.0.1 | MIT | Kevin Deng | https://github.com/sxzz/ast-kit |
| ast-walker-scope | 0.10.0 | MIT | Kevin Deng | https://github.com/sxzz/ast-walker-scope |
| birpc | 2.9.0 | MIT | Anthony Fu | https://github.com/antfu-collective/birpc |
| chokidar | 6.0.0 | MIT | Paul Miller | https://github.com/paulmillr/chokidar |
| class-variance-authority | 0.7.1 | Apache-2.0 | Joe Bell | https://github.com/joe-bell/cva |
| clsx | 2.1.1 | MIT | Luke Edwards | https://github.com/lukeed/clsx |
| cn | 0.5.2 | MIT | (see package LICENSE) | https://github.com/shadcn-ui/cn |
| confbox | 0.3.2 | MIT | (see package LICENSE) | https://github.com/unjs/confbox |
| confbox | 0.1.8 | MIT | (see package LICENSE) | https://github.com/unjs/confbox |
| copy-anything | 4.1.5 | MIT | Luca Ban - Mesqueeb | https://github.com/mesqueeb/copy-anything |
| crelt | 1.0.7 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/marijn/crelt |
| csstype | 3.2.4 | MIT | Fredrik Nicol | https://github.com/frenic/csstype |
| d3-dispatch | 3.0.2 | ISC | Mike Bostock | https://github.com/d3/d3-dispatch |
| d3-force | 3.0.1 | ISC | Mike Bostock | https://github.com/d3/d3-force |
| d3-quadtree | 3.0.2 | ISC | Mike Bostock | https://github.com/d3/d3-quadtree |
| d3-timer | 3.0.2 | ISC | Mike Bostock | https://github.com/d3/d3-timer |
| defu | 6.1.7 | MIT | (see package LICENSE) | https://github.com/unjs/defu |
| entities | 7.0.1 | BSD-2-Clause | Felix Boehm | https://github.com/fb55/entities |
| estree-walker | 3.0.3 | MIT | Rich Harris | https://github.com/Rich-Harris/estree-walker |
| estree-walker | 2.0.2 | MIT | Rich Harris | https://github.com/Rich-Harris/estree-walker |
| exsolve | 1.2.0 | MIT | (see package LICENSE) | https://github.com/unjs/exsolve |
| fdir | 6.5.0 | MIT | thecodrr | https://github.com/thecodrr/fdir |
| framer-motion | 14.14.0 | MIT | Matt Perry | https://github.com/motiondivision/motion/ |
| hey-listen | 1.0.8 | MIT | Matt Perry | https://github.com/Popmotion/hey-listen |
| hookable | 5.5.3 | MIT | (see package LICENSE) | https://github.com/unjs/hookable |
| local-pkg | 1.2.1 | MIT | Anthony Fu | https://github.com/antfu-collective/local-pkg |
| local-pkg | 2.0.0 | MIT | Anthony Fu | https://github.com/antfu-collective/local-pkg |
| magic-string | 0.30.21 | MIT | Rich Harris | https://github.com/Rich-Harris/magic-string |
| magic-string | 1.4.5 | MIT | Rich Harris | https://github.com/Rich-Harris/magic-string |
| magic-string-ast | 1.0.3 | MIT | Kevin Deng | https://github.com/sxzz/magic-string-ast |
| mitt | 3.0.1 | MIT | (see package LICENSE) | https://github.com/developit/mitt |
| mlly | 1.8.2 | MIT | (see package LICENSE) | https://github.com/unjs/mlly |
| motion-dom | 14.14.0 | MIT | Matt Perry | https://github.com/motiondivision/motion |
| motion-utils | 14.7.0 | MIT | Matt Perry | https://github.com/motiondivision/motion |
| motion-v | 2.13.0 | MIT | (see package LICENSE) | https://github.com/motiondivision/motion-vue |
| muggle-string | 1.0.5 | MIT | (see package LICENSE) | https://github.com/johnsoncodehk/muggle-string |
| nanoid | 3.3.20 | MIT | Andrey Sitnik | https://github.com/ai/nanoid |
| nostics | 1.4.0 | MIT | Anthony Fu | https://github.com/vercel-labs/nostics |
| ohash | 2.0.12 | MIT | (see package LICENSE) | https://github.com/unjs/ohash |
| pathe | 2.0.3 | MIT | (see package LICENSE) | https://github.com/unjs/pathe |
| perfect-debounce | 1.0.0 | MIT | (see package LICENSE) | https://github.com/unjs/perfect-debounce |
| perfect-debounce | 2.1.0 | MIT | (see package LICENSE) | https://github.com/unjs/perfect-debounce |
| picocolors | 1.1.1 | ISC | Alexey Raspopov | https://github.com/alexeyraspopov/picocolors |
| picomatch | 4.0.7 | MIT | Jon Schlinkert | https://github.com/micromatch/picomatch |
| pinia | 3.0.4 | MIT | Eduardo San Martin Morote | https://github.com/vuejs/pinia |
| pkg-types | 1.3.1 | MIT | (see package LICENSE) | https://github.com/unjs/pkg-types |
| pkg-types | 2.4.0 | MIT | (see package LICENSE) | https://github.com/unjs/pkg-types |
| postcss | 8.5.33 | MIT | Andrey Sitnik | https://github.com/postcss/postcss |
| quansync | 0.2.11 | MIT | Anthony Fu | https://github.com/quansync-dev/quansync |
| quansync | 1.0.0 | MIT | Anthony Fu | https://github.com/quansync-dev/quansync |
| readdirp | 5.1.1 | MIT | Thorsten Lorenz (thlorenz.com) | https://github.com/paulmillr/readdirp |
| reka-ui | 2.11.0 | MIT | UnoVue Contributors | https://github.com/unovue/reka-ui |
| rfdc | 1.4.1 | MIT | David Mark Clements | https://github.com/davidmarkclements/rfdc |
| scule | 1.3.0 | MIT | (see package LICENSE) | https://github.com/unjs/scule |
| source-map-js | 1.2.4 | BSD-3-Clause | Valentin 7rulnik Semirulnik | https://github.com/7rulnik/source-map-js |
| speakingurl | 14.0.1 | BSD-3-Clause | Sascha Droste | https://github.com/pid/speakingurl |
| style-mod | 4.1.5 | MIT | Marijn Haverbeke | https://code.haverbeke.berlin/marijn/style-mod |
| superjson | 2.2.7 | MIT | Simon Knott | https://github.com/blitz-js/superjson |
| tailwind-merge | 3.7.1 | MIT | Dany Castillo | https://github.com/dcastil/tailwind-merge |
| tinyglobby | 0.2.17 | MIT | Superchupu | https://github.com/SuperchupuDev/tinyglobby |
| tslib | 2.9.1 | 0BSD | Microsoft Corp. | https://github.com/Microsoft/tslib |
| tw-animate-css | 1.4.0 | MIT | Luca Bosin | https://github.com/Wombosvideo/tw-animate-css |
| ufo | 1.6.4 | MIT | (see package LICENSE) | https://github.com/unjs/ufo |
| unplugin | 3.7.0 | MIT | (see package LICENSE) | https://github.com/unjs/unplugin |
| unplugin-utils | 0.3.2 | MIT | Kevin Deng | https://github.com/sxzz/unplugin-utils |
| vue | 3.5.46 | MIT | Evan You | https://github.com/vuejs/core |
| vue-router | 5.5.3 | MIT | Eduardo San Martin Morote | https://github.com/vuejs/router |
| w3c-keyname | 2.2.8 | MIT | Marijn Haverbeke | https://github.com/marijnh/w3c-keyname |
| webpack-virtual-modules | 0.6.2 | MIT | SysGears INC | https://github.com/sysgears/webpack-virtual-modules |

#### Frontend build toolchain (used to build; not shipped in the UI bundle) — 27 packages

| Package | Version | License | Author / holder | Source |
|---|---|---|---|---|
| @jridgewell/gen-mapping | 0.3.13 | MIT | Justin Ridgewell | https://github.com/jridgewell/sourcemaps |
| @jridgewell/remapping | 2.3.5 | MIT | Justin Ridgewell | https://github.com/jridgewell/sourcemaps |
| @jridgewell/resolve-uri | 3.1.3 | MIT | Justin Ridgewell | https://github.com/jridgewell/resolve-uri |
| @jridgewell/sourcemap-codec | 1.6.0 | MIT | Justin Ridgewell | https://github.com/jridgewell/sourcemaps |
| @jridgewell/trace-mapping | 0.3.31 | MIT | Justin Ridgewell | https://github.com/jridgewell/sourcemaps |
| @tailwindcss/node | 4.3.5 | MIT | (see package LICENSE) | https://github.com/tailwindlabs/tailwindcss |
| @tailwindcss/oxide | 4.3.5 | MIT | (see package LICENSE) | https://github.com/tailwindlabs/tailwindcss |
| @tailwindcss/vite | 4.3.5 | MIT | (see package LICENSE) | https://github.com/tailwindlabs/tailwindcss |
| @types/estree | 1.0.11 | MIT | (see package LICENSE) | https://github.com/DefinitelyTyped/DefinitelyTyped |
| detect-libc | 2.1.2 | Apache-2.0 | Lovell Fuller | https://github.com/lovell/detect-libc |
| enhanced-resolve | 5.27.0 | MIT | Tobias Koppers @sokra | https://github.com/webpack/enhanced-resolve |
| esbuild | 0.28.2 | MIT | (see package LICENSE) | https://github.com/evanw/esbuild |
| fdir | 6.5.0 | MIT | thecodrr | https://github.com/thecodrr/fdir |
| graceful-fs | 4.2.12 | BlueOak-1.0.0 | (see package LICENSE) | https://github.com/isaacs/node-graceful-fs |
| jiti | 2.7.0 | MIT | (see package LICENSE) | https://github.com/unjs/jiti |
| lightningcss | 1.33.0 | MPL-2.0 | (see package LICENSE) | https://github.com/parcel-bundler/lightningcss |
| magic-string | 1.4.5 | MIT | Rich Harris | https://github.com/Rich-Harris/magic-string |
| nanoid | 3.3.20 | MIT | Andrey Sitnik | https://github.com/ai/nanoid |
| picocolors | 1.1.1 | ISC | Alexey Raspopov | https://github.com/alexeyraspopov/picocolors |
| picomatch | 4.0.7 | MIT | Jon Schlinkert | https://github.com/micromatch/picomatch |
| postcss | 8.5.33 | MIT | Andrey Sitnik | https://github.com/postcss/postcss |
| rollup | 4.68.8 | MIT | Rich Harris | https://github.com/rollup/rollup |
| source-map-js | 1.2.4 | BSD-3-Clause | Valentin 7rulnik Semirulnik | https://github.com/7rulnik/source-map-js |
| tailwindcss | 4.3.5 | MIT | (see package LICENSE) | https://github.com/tailwindlabs/tailwindcss |
| tapable | 2.3.4 | MIT | Tobias Koppers @sokra | http://github.com/webpack/tapable |
| tinyglobby | 0.2.17 | MIT | Superchupu | https://github.com/SuperchupuDev/tinyglobby |
| vite | 7.3.8 | MIT | Evan You | https://github.com/vitejs/vite |

---

## 7. Documentation site

`docs/` is built with VitePress 1.6 (MIT, https://github.com/vuejs/vitepress).
`docs/package-lock.json` resolves 173 packages, all used to build the site:
MIT (167), ISC (2: `@ungap/structured-clone`, `picocolors`), BSD-3-Clause
(2: `source-map-js`, `speakingurl`), BSD-2-Clause (1: `entities`) and
CC0-1.0 (1: `@iconify-json/simple-icons` 1.2.104, icon data from
https://github.com/simple-icons/simple-icons). The brand logos in Simple
Icons are trademarks of their owners; CC0 covers the data, not the marks.
The published site bundles Vue and VitePress runtime code (MIT) and the
fonts in §2, with their OFL texts in `docs/public/fonts/`.

---

## 8. Apache-2.0 NOTICE contents

Apache License 2.0 §4(d) requires redistributions to include the NOTICE
text of these packages:

**yarl** (https://github.com/aio-libs/yarl) and **propcache**
(https://github.com/aio-libs/propcache):

```
Copyright 2016-2021, Andrew Svetlov and aio-libs team

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

No other Apache-2.0 package in the inventory ships a NOTICE file.
Re-check at each release.

---

## 9. License texts

The short permissive licenses are reproduced below with placeholder
copyright lines. Each
component's own `LICENSE` file, with its own copyright line, is the
authoritative text and must be shipped with bundled components.

Long licenses are linked:

| License | Text |
|---|---|
| Apache License 2.0 | https://www.apache.org/licenses/LICENSE-2.0.txt |
| Mozilla Public License 2.0 | https://www.mozilla.org/en-US/MPL/2.0/ |
| SIL Open Font License 1.1 | https://openfontlicense.org/open-font-license-official-text/ |
| Python Software Foundation License 2.0 | https://docs.python.org/3/license.html |
| CNRI Python License | https://spdx.org/licenses/CNRI-Python.html |
| Blue Oak Model License 1.0.0 | https://blueoakcouncil.org/license/1.0.0 |
| Creative Commons Attribution 4.0 International | https://creativecommons.org/licenses/by/4.0/legalcode |
| Creative Commons Attribution 3.0 Unported (FuzzDB) | https://creativecommons.org/licenses/by/3.0/legalcode |
| CC0 1.0 Universal | https://creativecommons.org/publicdomain/zero/1.0/legalcode |

**MPL-2.0 source availability.** `certifi` (backend) and `lightningcss`
(frontend build tool) are MPL-2.0. Phantom does not modify them. They are
installed by the package manager, also when a container image is built;
their source is available at https://github.com/certifi/python-certifi and
https://github.com/parcel-bundler/lightningcss.

### 9.1 MIT License

```
Copyright (c) <year> <copyright holders>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### 9.2 ISC License

```
Copyright (c) <year> <copyright holders>

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### 9.3 BSD 3-Clause License

```
Copyright (c) <year>, <copyright holders>

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### 9.4 BSD 2-Clause License

Same as §9.3 without clause 3.

### 9.5 Zero-Clause BSD (0BSD) — `tslib`

```
Copyright (c) Microsoft Corporation.

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH
REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT,
INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM
LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR
OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
PERFORMANCE OF THIS SOFTWARE.
```

### 9.6 MIT No Attribution (MIT-0) — `cffi`

The MIT text in §9.1 without the condition that the notice be included.

---

## 10. Reserved: Skills Engine adapted material

This section is reserved for material the planned Skills Engine adapts
from third parties. It is empty today because nothing has been adapted.
See `docs/research/skills-upstream-assessment.md`; the default there is
to implement independently.

**Rules for every adapted item:**

1. The item keeps its original license. Adapted MIT code stays MIT.
   Adapted CC BY 4.0 content stays CC BY 4.0.
2. **Phantom's MIT License does not replace CC BY 4.0.** CC BY 4.0
   §2(a)(5)(B) prohibits additional terms or technical measures that
   restrict recipients' exercise of the licensed rights. Phantom's own
   additions to an adapted item are under the MIT License; the underlying
   CC BY material stays under CC BY (§3(a)(4)).
3. Where upstream licensing is ambiguous (as with
   `elementalsouls/Claude-BugHunter`, where code is MIT and content is
   stated as CC BY 4.0 in some files and MIT in others), carry **both**
   notices.
4. Record provenance in the skill's metadata (`upstream_repo`,
   `upstream_commit`, `upstream_path`, `upstream_license`,
   `copyright_holders`, `changes`) and repeat it here.
5. Do not adapt material derived from HackTricks, disclosed bug reports,
   Bugcrowd VRT text or FIRST CVSS tables without separate review.

**Entry format:**

```
### <Phantom skill id> — adapted from <upstream title>

Source:      <repository URL>/blob/<pinned commit>/<path>
             (pinned commit: <full 40-character SHA>, retrieved <date>)
Author(s):   <name(s) as stated upstream>
             e.g. "Sachin Sharma / Claude-BugHunter";
             "Claude Bug Bounty Hunter Contributors" for the vendored base
Copyright:   <exact upstream copyright line>
License:     CC BY 4.0 — https://creativecommons.org/licenses/by/4.0/
             and/or MIT — text in §9.1 with the upstream copyright line
Changes:     Adapted by Phantom Framework: <what changed, e.g. "rewritten
             as a structured checklist; examples removed; terminology
             changed">. <date>.
Disclaimer:  Provided by the licensor "as is", without warranties
             (CC BY 4.0 §5).
Status:      The adapted material remains under the license(s) above.
```

---

*In umbris vigemus.*
