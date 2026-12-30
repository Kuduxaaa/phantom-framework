# Phantom Framework — Product & Engineering Roadmap

> **In umbris vigemus.**
>
> A local-first, extensible security research workstation for authorized bug bounty,
> penetration testing, application security and security teams.
>
> Deep manual HTTP tooling, connected research memory, visual intelligence,
> and first-class programmatic access for approved AI-assisted workflows.

**Revision:** 2026-12-30 · **Status:** Proposed roadmap / living document

## Release sequence

347 of 414 tasks are done, counted on 2026-12-30. The
[roadmap page](https://kuduxaaa.github.io/phantom-framework/en/roadmap/)
counts them again each time the site is built.

| Milestone | Priority | Done | Outcome |
|---|---|---|---|
| [M0 — Core integrity](docs/roadmap/m0-core-integrity.md) | P0 | 45/45 | One reliable service layer, secure persistence, enforceable scope and real UI state |
| [M1 — Proxy & HTTP workspace](docs/roadmap/m1-proxy-http-workspace.md) | P0/P1 | 40/40 | Daily-driver manual HTTP research, reliable capture and replay |
| [M2 — Research utilities](docs/roadmap/m2-research-utilities.md) | P1 | 29/30 | Decoder, Comparer, token analysis, browser and session workspace |
| [M3 — Scanner & asset intelligence](docs/roadmap/m3-scanner-assets.md) | P1 | 36/36 | Measurable scanner quality, asset inventory and graph |
| [M4 — Bounty workspace](docs/roadmap/m4-bounty-integrations.md) | P1/P2 | 44/44 | HackerOne and Bugcrowd program ingestion, scope changes and report lifecycle |
| [M5 — Evidence & reporting](docs/roadmap/m5-evidence-reporting.md) | P1/P2 | 29/29 | Reproducible findings, notes and professional report delivery |
| [M6 — Workflows & extensibility](docs/roadmap/m6-workflows-extensibility.md) | P2 | 24/25 | Governed jobs, plugins and reusable research workflows |
| [M7 — AI research copilot](docs/roadmap/m7-ai-research.md) | P2 | 20/25 | Evidence-grounded assistance, bounded tool access and human review |
| [M8 — Team & enterprise](docs/roadmap/m8-enterprise.md) | P3 | 21/28 | Shared workspaces, governance, private execution and integrations |
| [M9 — Distribution & ecosystem](docs/roadmap/m9-distribution.md) | P2/P3 | 9/16 | Stable releases, documentation, SDK and optional hosted services |
| [M10 — Code & autonomy](docs/roadmap/m10-code-and-autonomy.md) | P1/P2 | 38/59 | Recon module, source code review joined with dynamic testing, one vulnerability data model, CI and autonomous pentests |
| [M11 — Autonomous operations](docs/roadmap/m11-autonomous-operations.md) | P1 | 11/14 | Operation-plan graph, exploit chaining across findings, multi-identity authorization testing and parallel work |
| [M12 — Kill-chain & post-exploitation](docs/roadmap/m12-kill-chain-post-exploitation.md) | P2 | 0/12 | Authorized foothold, C2, privilege escalation, lateral movement and domain specialists (AD, cloud, RE), all inside the engagement gate |
| [M13 — Evaluation & model operations](docs/roadmap/m13-evaluation-model-ops.md) | P1/P2 | 1/11 | Full-loop external benchmarks with published traces, retrievable methodology skills, model routing and tiering, telemetry and cost |

Milestones may overlap. Start read-only bounty provider integration early once the scope data model is stable; do not wait for all scanner enhancements. Build enterprise controls before opening any shared or hosted environment to customers.

## Roadmap documents

The roadmap is split by area. Each file is self-contained.

| Document | Contents |
|---|---|
| [Product direction](docs/roadmap/product-direction.md) | What Phantom is, status conventions, existing baseline |
| [Status](docs/roadmap/status.md) | Available today, known limitations, planned work |
| [Verification log](docs/roadmap/verification-log.md) | What each commit delivered and how it was verified |
| [Parity matrix](docs/roadmap/parity-matrix.md) | GUI / REST / MCP coverage per capability |
| [Definition of done](docs/roadmap/definition-of-done.md) | Checklist for every page, component and capability |
| [Quality gates](docs/roadmap/quality-gates.md) | What to measure before public releases |
| [References](docs/roadmap/references.md) | External documentation and integration constraints |
| Milestones | M0–M13, linked in the release sequence above |

The architectural direction behind all of it is in
[docs/architecture.md](docs/architecture.md).

**Build for researchers. Ship complete workflows. Keep the core open.**

⛩️ **PHANTOM** — *In umbris vigemus.*
