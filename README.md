# Phantom Framework

[![License: MIT](https://img.shields.io/badge/license-MIT-f0553a.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-async-009688.svg)](https://fastapi.tiangolo.com)
[![Vue 3](https://img.shields.io/badge/Vue-3-42b883.svg)](https://vuejs.org)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](https://github.com/Kuduxaaa/phantom-framework)

> **A local-first security research workstation.**

Phantom is where a web security engagement lives from the first captured
request to the final report. It brings an intercepting proxy, a manual
HTTP workspace, signature scans, research notes, findings and reports into
one workspace, built around a conversation with an agent. Scope is
enforced by the backend for every interface, secrets are masked
everywhere, and AI agents work on the same data as you, under the grants
you give them.

It is built for penetration testers, bug bounty hunters and product
security teams who want their traffic, evidence and notes connected
instead of scattered across tools and files. Everything runs on your
machine and listens on `127.0.0.1`.

**Documentation:** <https://kuduxaaa.github.io/phantom-framework/>.
Start with [Getting started](docs/getting-started.md) and
[Concepts](docs/concepts.md).

**Status: alpha.** The capabilities below work today and are covered by
tests; what is partial or planned is marked, and the full list is on the
[status page](docs/roadmap/status.md).

---

## What you can do today

**Set up the engagement**
- In- and out-of-scope rules (exact hosts, `*.` suffixes, IP addresses,
  CIDR ranges, URL prefixes and `host:port`), enforced by the backend on
  target creation, scan start, replay, every engine request and every
  agent call.
- Targets with tags, bookmarks and notes.

**Capture traffic**
- Embedded MITM proxy (HTTP/1.1, HTTP/2, CONNECT/TLS, WebSocket) with
  upstream TLS verified by default.
- HTTP history with filters, saved views, tags and bookmarks; a shared
  message viewer (Pretty, Raw, Hex, sandboxed Preview) over the original
  bytes; capture filters and retention; HAR import and export.
- Intercept: hold requests and responses, edit, forward or drop, with
  filter rules and a timeout.

**Investigate**
- Repeater with persistent tabs and send history, Intruder attacks with
  payload collections, Comparer, and an offline Decoder with a token
  inspector. Requests are sent exactly as you write them.
- Signature scans: a crawler and a YAML signature engine with 27 built-in
  signatures and your own, validated by the backend.

**Document and report**
- Research notes in Markdown with `[[kind:id]]` references to live
  objects, backlinks, templates and revisions.
- Findings with triage states, proof of concept and evidence.
- Report Studio: reports built from findings and evidence by reference,
  review, frozen snapshots, Markdown, printable HTML and Word export.
- Files: upload, view and edit files of any type (text, Markdown,
  images, PDF, hex), with revisions, trash, quarantine of active content
  and checksums. Every note is a Markdown file, and files attach to
  findings and reports as evidence with the revision pinned.
- Recon: what is known about a host on one page, from DNS, certificates and
  public archives to its ports, technologies and TLS.
- Asset Intelligence: an inventory of typed assets with provenance and
  relations, built from what you capture, scan and import.

**Work with agents**
- MCP server inside the backend, with tools for what the interface does,
  personal access tokens, per-capability grants, server-side redaction and
  an audit trail.
- An Agent page and side panel for persistent conversations with a
  connected agent (Claude Code through the Bridge) or a model provider
  Phantom calls itself, with tasks, approvals, attachments by reference
  and live streaming.
- Skills: reusable research procedures in `SKILL.md`, a built-in
  collection and your own, loaded by the agent when a task calls for one.

---

## Quick start

Phantom is a local-first workstation: it runs on your own machine and is
not deployed to a server.

### Install

On Windows, in PowerShell:

```powershell
irm https://kuduxaaa.github.io/phantom-framework/install.ps1 | iex
```

On Linux, macOS or WSL:

```bash
curl -fsSL https://kuduxaaa.github.io/phantom-framework/install.sh | sh
```

Then type `phantom` and open http://127.0.0.1:5173. `phantom update` gets
the newest version and keeps your data. What the installer does is in
[Getting started](docs/getting-started.md#install).

### Docker

```bash
docker compose up --build
```

Open http://127.0.0.1:3000, go through the short first run, start capture
on the **Proxy** page and point a dedicated browser profile at
`127.0.0.1:8080`.
Download the interception CA from the proxy settings to inspect HTTPS.

### From the repository

```bash
pip install -r backend/requirements.txt
```

```bash
python run.py
```

`run.py` applies migrations, then starts the API on port 8000 and the
interface on port 5173. It works on Windows, macOS, Linux and WSL;
`python run.py --help` lists ports and options.

### Connect an agent

Create a token in **Settings → AI & Agents → Add connection → Bridge**,
then register
the server with your MCP client, for example:

```bash
claude mcp add --transport http phantom http://127.0.0.1:8000/mcp --header "Authorization: Bearer phm_pat_…"
```

With Docker the URL is `http://127.0.0.1:3000/api/v1/mcp`. See the
[MCP server](docs/agents/mcp.md) guide for tools, grants and the stdio
bridge.

### Tests

```bash
cd backend && python -m pytest
```

```bash
cd frontend && npm test
```

The backend tests need `pip install -r backend/requirements-dev.txt`.

---

## Repository layout

```
phantom-framework/
├── run.py                 # one-command local launcher
├── docker-compose.yml     # postgres + backend + nginx frontend, loopback only
├── backend/
│   ├── app/
│   │   ├── api/           # REST + WebSocket boundary (thin routers)
│   │   ├── services/      # use cases, transactions, domain events
│   │   ├── repositories/  # queries
│   │   ├── models/        # SQLAlchemy models
│   │   ├── schemas/       # Pydantic request/response models
│   │   ├── engines/       # pluggable scan engines (crawler, signature)
│   │   ├── runtime/       # embedded proxy, scan runner, replay, Intruder, Bridge
│   │   ├── core/          # scope, redaction, signatures, proxy core, TLS, events
│   │   └── mcp/           # MCP server (tools over the same services)
│   ├── migrations/        # Alembic
│   ├── templates/         # built-in signatures
│   └── tests/
├── frontend/              # Vue 3 interface, see frontend/README.md
└── docs/                  # documentation site, see docs/README.md
```

How the pieces fit together is described in
[Architecture](docs/architecture.md).

---

## Signatures

Scans run declarative YAML signatures. A small example:

```yaml
id: example-git-config
name: Exposed Git configuration
severity: medium
info:
  cwe-id: CWE-538
  remediation: Block access to version control folders on the web server.

requests:
  - method: GET
    path:
      - "/.git/config"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - "[core]"
```

Requests, matchers, extractors, variables, payload attacks and more
examples are in the [signature authoring guide](docs/reference/signatures/index.md).

---

## Roadmap

See [ROADMAP.md](ROADMAP.md) and the [status page](docs/roadmap/status.md).

---

## Contributing

Contributions are welcome! This project is in early development, and we're building the foundation together.

**Ways to contribute:**
- Report bugs and request features via Issues
- Submit pull requests for bug fixes or new features
- Improve documentation
- Share detection templates
- Test on different environments

Contributions are accepted under the [MIT License](LICENSE).
See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, code style and tests.

Found a vulnerability? Report it privately as described in
[SECURITY.md](SECURITY.md); the deployment Phantom supports is described
in the [threat model](docs/reference/threat-model.md).

---

## License

Phantom Framework is released under the [MIT License](LICENSE). Use it for
anything, including commercial work; keep the copyright notice and the
license text in copies.

Third-party components and the externally authored detection templates keep
their own licenses ([THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

---

## Support Phantom

Phantom is free and open source. If it helps your research, donations keep
it moving. Send only the asset and network named for each address.

| Asset | Network | Address |
|---|---|---|
| USDT | Tron (TRC-20) | `TGNZUGsTb5PLCPVyN9Tc22QrFa1M69ZDJ5` |
| SOL | Solana | `5q6dVaKN6rh8haGVkYF8iZvg6aiXSzdkNzjbeRcPS4gM` |
| ETH | Ethereum (ERC-20) | `0x2cf277dd62d803f094426bc42ecaa426e9695f97` |

More on the [Support page](https://kuduxaaa.github.io/phantom-framework/en/support).

---

## Disclaimer

**For Educational and Authorized Testing Only**

This tool is designed for security professionals, penetration testers, and bug bounty hunters conducting authorized security assessments. Users are solely responsible for complying with applicable laws and regulations.

**Usage Rules:**
- Only test systems you own or have explicit permission to test
- Respect bug bounty program rules and scope
- Never use for malicious purposes
- Always practice responsible disclosure

The authors and contributors are not responsible for misuse or damage caused by this tool.

---

## Contact

- **Issues**: [GitHub Issues](https://github.com/Kuduxaaa/phantom-framework/issues)
- **Discussions**: [GitHub Discussions](https://github.com/Kuduxaaa/phantom-framework/discussions)

---

<p align="center">
  <code>In umbris vigemus</code>
</p>
