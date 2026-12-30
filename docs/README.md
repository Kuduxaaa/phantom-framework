# Documentation map

Every page of the Phantom documentation, grouped the way the site's
sidebar is. The guides follow a research session in order: set the scope,
capture traffic, investigate it, then document what you found. The
published site is at <https://kuduxaaa.github.io/phantom-framework/>.

## Introduction

| Page | Covers |
|---|---|
| [Getting started](getting-started.md) | Requirements, running with Docker or locally, connecting an agent, running the tests |
| [Why Phantom](why-phantom.md) | What published research on LLM-assisted penetration testing found, and the Phantom mechanism that answers each finding |
| [Concepts](concepts.md) | What Phantom is and who it is for; the workspace, scope, research objects, evidence, provenance, redaction, agents; a research session end to end; our principles |
| [Architecture](architecture.md) | Processes, backend layers, the proxy, realtime events, MCP and the Agent Bridge, the interface, the stack |

## Capture

| Page | Covers |
|---|---|
| [Workspace and scope](guides/workspace.md) | The workspace, scope entries and where scope is enforced, targets, engagement rules, data policy, emergency stop |
| [Session profiles](guides/session-profiles.md) | Test accounts Repeater, scans and attacks can send as |
| [Proxy](guides/proxy/index.md) | Starting the proxy, browser and CA setup, listener and TLS settings, how it is built, security |
| [HTTP history](guides/proxy/history.md) | What a flow stores, display decoding, the message viewer, downloads, deletion, replay |
| [Protocols and Intercept](guides/proxy/protocols.md) | HTTP/1.x, HTTP/2, CONNECT, WebSocket, the HTTP/3 gap, upstream TLS, the full Intercept reference |
| [Capture and retention](guides/proxy/capture.md) | Capture filters, body and memory limits, retention, pruning, storage statistics |
| [HAR import and export](guides/proxy/har.md) | Streaming HAR 1.2 export under the redaction policy, import with preview |
| [WebSocket sessions](guides/proxy/websocket.md) | What is recorded per message, limits, frames API and export, MCP tools |
| [Match and replace](guides/proxy/match-replace.md) | Rules that rewrite traffic passing through the proxy |
| [Upstream proxy](guides/proxy/upstream.md) | Sending research traffic through another proxy |
| [Research browser](guides/research-browser.md) | A browser set up for the proxy with one click |

## Investigate

| Page | Covers |
|---|---|
| [Repeater](guides/repeater.md) | Persistent tabs, drafts, exact sending, send history |
| [Request collections](guides/collections.md) | Saved requests with variables |
| [Intruder](guides/intruder.md) | Attacks from a captured request: positions, payload sources, attack modes, results |
| [Access check](guides/access-check.md) | Broken access control: chosen requests sent as every account and signed out, a matrix of who got the owner's data |
| [Payload collections](guides/payloads.md) | Global and workspace payload lists, provenance, import and export |
| [Comparer](guides/comparer.md) | Saved comparisons of flows by reference, Split, Unified and Bytes views |
| [Decoder](guides/decoder.md) | Offline encodings, compression, hashes, step chains and the token inspector |
| [Sequencer](guides/sequencer.md) | How random a site's tokens are |
| [Out-of-band callbacks](guides/oob.md) | Callback URLs that catch blind issues |
| [Scans](guides/scans.md) | The crawler and signature engines, scan options, lifecycle, the signature library |
| [Scan research](guides/scan-research.md) | How a scan forms hypotheses, tests and proves them, its limits and your say in it |
| [Autopilot](guides/autopilot.md) | A whole assessment from a goal: scan, research, independent check, report |
| [Operation plans](guides/operation-plans.md) | An engagement as a graph of objectives: prerequisites, facts with evidence, attack paths, progress |
| [Workflows](guides/workflows.md) | Steps that run by themselves when something happens |
| [Bug bounty programs](guides/programs.md) | Reading a platform's programs through the API |
| [Pipelines (CI/CD)](guides/ci.md) | Sending a pipeline's results to Phantom and asking whether a build may ship |
| [Execution environments](guides/execution-environments.md) | Running scans from another network through a worker you approve |

## Document

| Page | Covers |
|---|---|
| [Research notes](guides/notes.md) | Markdown notes per workspace, folders, tags, `[[kind:id]]` references and backlinks, revisions, templates, export |
| [Annotations and tags](guides/annotations.md) | Tags, bookmarks and notes on flows, targets and findings; saved history views |
| [Findings](guides/findings.md) | Manual and engine-produced findings, triage states, evidence, connections |
| [Asset Intelligence](guides/assets.md) | Typed assets with canonical keys, observations, provenance, relations and imports |
| [Report Studio](guides/reports.md) | Reports built from findings and evidence by reference, review, snapshots, export |
| [Executive summary](guides/executive-summary.md) | The state of the work in one page of figures |
| [Issue trackers](guides/trackers.md) | Sending findings to GitHub, GitLab, Jira, Linear and DefectDojo |
| [Slack and Linear](guides/integrations.md) | Asking Phantom in Slack and Linear, and Linear issues from findings |
| [Webhooks](guides/webhooks.md) | Telling other systems when something changes |
| [Notifications](guides/notifications.md) | What the bell shows, rules and quiet hours |
| [Usage](guides/usage.md) | What this installation holds and did, per workspace and in total |

## Agents and MCP

| Page | Covers |
|---|---|
| [MCP server](agents/mcp.md) | Connecting agents with a token, the stdio bridge, the tools and the safety model |
| [MCP resources and events](agents/mcp-realtime.md) | Read-only resources and change notifications |
| [Claude Code](agents/claude-code.md) | The live channel and the tools, step by step ([troubleshooting](agents/claude-code-troubleshooting.md)) |
| [Agent authentication](agents/authentication.md) | Personal access tokens, rotation and revocation, agent identity and status |
| [Agent permissions](agents/permissions.md) | Resources, actions, presets, enforcement, hard rules, audit |
| [Agent approvals](guides/agent-approvals.md) | What waits for you, how to answer, Bypass |
| [Agent interface control](agents/ui-control.md) | What an agent can open, highlight and select in your window |
| [Agent Bridge](agents/bridge.md) | Conversations, tasks and approvals for agents; components and phases |
| [Bridge protocol](agents/bridge-protocol.md) | Handshake, messages and delivery, streaming, tasks, approvals, events, errors |
| [Bridge routes](agents/bridge-routes.md) | Every Bridge route with its body and answer |
| [Model providers](agents/model-providers.md) | Cloud and local model providers: setup, sharing, grants, budgets and usage |
| [Evidence and evaluation](agents/ai-evaluation.md) | Evidence citations checked against the workspace, and the fixtures that test injection and permissions |
| [Skills](skills/index.md) | Research procedures an agent loads when a task calls for one |
| [Skill format](skills/format.md) | `SKILL.md`: fields, sections, limits |
| [Writing skills](skills/development.md) | Making your own |
| [Reference client](examples/bridge_client.py) | A small Bridge client: hello, events with resume, replies, tasks |

## Plugins

| Page | Covers |
|---|---|
| [Plugins](plugins/index.md) | Report formats, importers and body views from plugins; installing, using, the examples |
| [Manifest](plugins/manifest.md) | phantom-plugin.json, permissions, contributions, package rules |
| [Handler contracts](plugins/contracts.md) | What each handler gets and returns, the phantom_plugin helpers, testing |
| [Lifecycle](plugins/lifecycle.md) | Consent, updates and new permissions, pinning, failures, storage |
| [Security](plugins/security.md) | Process isolation, masking, limits, and what isolation does not cover |
| [Signing](plugins/signing.md) | Signing a package and trusting a publisher |
| [Catalogs](plugins/catalog.md) | Lists of plugins to install from |

## Files



| Page | Covers |
|---|---|
| [Workspace files](files/index.md) | Files as research objects: identity, folders, revisions, links |
| [File storage](files/storage.md) | The storage adapter and on-disk layout |
| [Markdown files and notes](files/markdown-notes.md) | How Markdown files and research notes share one model |

## Reference

| Page | Covers |
|---|---|
| [Data models](reference/models/index.md) | Every database model with fields, relationships and enums |
| [Signature authoring](reference/signatures/index.md) | Writing YAML signatures: requests, matchers, extractors, variables, attacks, examples |
| [Accessibility](reference/accessibility.md) | Keyboard, screen reader, contrast and motion support, how we test it, known gaps |
| [API conventions](reference/api-conventions.md) | Identifiers, lists, errors and versions of `/api/v1` |
| [Access token](reference/access.md) | Signing in when Phantom is reachable from other machines |
| [Audit trail](reference/audit.md) | What agents did, sealed against changes |
| [Data handling](reference/data-handling.md) | Where data lives, how long, how it is protected |
| [Data lifecycle and backups](reference/backup.md) | Retention, deleting, backing up and restoring |
| [Configuration key](reference/config-key.md) | The key that encrypts stored secrets, and rotating it |
| [Diagnostics](reference/diagnostics.md) | Health checks, metrics and tracing |
| [Incident runbook](reference/incident-runbook.md) | Stopping, revoking and recovering |
| [Threat model](reference/threat-model.md) | What Phantom protects, from whom, and what it does not |
| [Deployment model](guides/deployment-models.md) | How Phantom is meant to run |
| [Releases](reference/releases.md) | Dependencies, security updates, supported platforms |
| [Changelog](reference/changelog.md) | What changed |
| [Localization](reference/localization.md) | Translating the interface |
| [Data tables](reference/tables.md) | How every list behaves: virtualization, sorting, filters, loading, errors, empty states and confirmations |
| [License](reference/license.md) | The MIT License in plain words, third-party components, contributing |

## Design notes

Decisions and designs behind modules that are built or being built:
[agent workspace](design/agent-workspace.md),
[workspace context](design/workspace-context.md),
[Intruder](design/intruder.md), [Intruder payloads](design/intruder-payloads.md),
[annotations and views](design/research-annotations.md) and
[files](design/workspace-files.md).

## Roadmap

[The roadmap](roadmap/index.md) is split by area:
[status](roadmap/status.md), the [verification log](roadmap/verification-log.md),
the generated [parity matrix](roadmap/parity-matrix.md), and milestones M0
to M13. The repository's [ROADMAP.md](../ROADMAP.md) is its index.
